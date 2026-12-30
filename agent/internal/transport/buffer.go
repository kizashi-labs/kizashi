// Package transport provides the gRPC transport layer with offline buffering.
package transport

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/edr-platform/agent/internal/telemetryloss"
)

// ErrCorruptSegment marks a segment that will never become readable: the file
// is truncated, its header is short, or it cannot be decrypted.
//
// **一時的な入出力の失敗と分けるために在ります。** ReadBatch はこの印が付いた
// ものだけを捨てて先へ進みます。権限や EIO のような直りうる失敗で捨てると、
// 直せるデータを落とします。
var ErrCorruptSegment = errors.New("segment は二度と読めません")

// RingBuffer is a size-limited disk-backed event buffer for offline operation.
// Events are written when the server is unreachable and drained on reconnection.
//
// ## 形: segment は record（＝退避した 1 バッチ）を追記していくファイル
//
//	<seq>.buf = [8 バイトの長さ][payload] [8 バイトの長さ][payload] ...
//
// payload は鍵があれば AES-256-GCM で 1 record ずつ暗号化します。
//
// ★**以前は 1 バッチ = 1 ファイルでした（2026-12-15 に変えた）。** 繋がって
// いない間は 500ms ごとに 1 バッチ（＝1 ファイル）ができ、ファイルの数の上限
// （10,000）に**約 83 分**で届いて、古い方から消えていました。イベントが 1 件の
// バッチは暗号化込みで約 0.5 KB なので、そのとき使っている容量は約 5 MB ——
// **容量の上限（既定 100 MB）の 5% しか使わずに捨てていた**ことになります。
// いまは segment が defaultSegmentBytes に達するまで同じファイルへ追記するので、
// 持てる量は容量で決まります（ファイルの数は 100 MB で約 400 本）。
//
// 1 record だけのファイル（以前の版が書いたもの）はそのまま読めます。
//
// When key is non-nil, segments are encrypted with AES-256-GCM at rest.
type RingBuffer struct {
	mu        sync.Mutex
	dir       string
	maxBytes  int64
	maxFiles  uint64 // cap on segment COUNT — a guard; with appending, bytes bind first
	shrinkAt  uint64 // recreate the dir on drain-to-empty if peak file count reached this
	segTarget int64  // start a new segment once appending would grow the current one past this
	key       []byte // 32-byte AES-256 key; nil = plaintext
	// legacyKey decrypts segments written before the key moved from
	// "agent ID から導出" to "乱数 + keyfile"。**読むときだけ**使います。
	// これが無いと、更新した瞬間に未送信の退避データが全部読めなくなります。
	legacyKey []byte

	// corrupt counts records dropped because they could never be read.
	// **黙って捨てないための数です。** 送れていないイベントが消えたことは、
	// どこかに残らないと誰も気づけません。
	corrupt atomic.Uint64
	used    atomic.Int64 // sum of segment file sizes

	head    uint64 // oldest segment not yet fully acked
	tail    uint64 // next segment sequence to create
	headRec int    // records of the head segment already acked (or skipped as corrupt)
	// segs holds what each live segment contains, so that Len, Ack and the
	// eviction count do not have to re-read files.
	segs    map[uint64]*segMeta
	pending int // records not yet acked, across all segments
	// open: segment tail-1 was created by this process and may be appended to.
	// **再起動の後は追記しません** —— 落ちる直前の書き込みが途中で切れている
	// かもしれないファイルの後ろに足すと、切れた所から後ろが全部読めなくなります。
	open      bool
	peakFiles uint64 // max (tail-head) since last shrink — drives the shrink heuristic
	// unknown counts segments whose record count could not be read yet (see
	// segMeta.unknown). 0 のときは数え直しを試みない。
	unknown int
	// cursorSeq/cursorRec are the saved cursor read at recovery, kept until the
	// head segment's record count is known (it cannot be checked before that).
	cursorSeq uint64
	cursorRec int

	// failSeq/failCount/failSince: 先頭の segment が続けて読めなかった回数と、
	// 最初に読めなかった時刻（noteHeadFailureLocked）。
	failSeq   uint64
	failCount int
	failSince time.Time
	now       func() time.Time // 試験が差し替える
}

// segMeta is what a segment holds.
type segMeta struct {
	records int   // complete records (whether or not they decrypt)
	bytes   int64 // file size
	torn    bool  // bytes after the last complete record that do not form a record
	// unknown: 起動時に開けなかった・測れなかったので、record の数が分からない。
	//
	// ★**0 件と同じに扱わないこと**（Codex の指摘、#2491）。0 件として覚えると、
	// ReadBatch はそのファイルを飛ばして次を返し、それを Ack したときに飛ばした
	// ファイルを**送らずにも数えずにも**消します。1 本だけなら Len() が 0 のままで、
	// 繋がり直しても送り出しが始まりません。分からない間はそこで止まり、
	// 読めるようになったら数え直します（一時的な失敗では捨てない、と同じ規則）。
	unknown bool
	// countErr: 件数を数えられなかった最後の理由（unknown のときだけ）。
	countErr error
}

const (
	// defaultMaxFiles bounds the segment count regardless of bytes. run1 reached
	// 71,446 files (one per batch), which bloated the ext4 directory inode to ~17MB
	// (ext4 never shrinks a directory) and slowed recover()/ReadDir.
	//
	// ★**いまは歯止めでしかありません。** segment に追記するようになったので、
	// 100 MB の上限では約 400 本で容量が先に効きます。これが効くのは 1 バッチが
	// defaultSegmentBytes を超える（＝1 本に 1 バッチ）ときだけで、そのときも
	// 10,000 本 × 256 KiB = 2.5 GB と、容量の方が先です。
	defaultMaxFiles = 10000
	// defaultShrinkAt: after the buffer drains fully (reconnect → drain → Ack), if it
	// had grown past this many files, recreate the directory to shed inode bloat.
	defaultShrinkAt = 1000
	// defaultSegmentBytes: a segment takes appended records until it would grow past
	// this. 追い出しはこの単位なので、上限 100 MB に対して 0.25% ずつ捨てます。
	defaultSegmentBytes = 256 << 10
	// cursorFile remembers how many records of the head segment are already acked,
	// so that a restart in the middle of a drain does not re-send them.
	//
	// ★**無いと、再起動のたびに head の segment の送り済みの分（最大 256 KiB ≒
	// 500 バッチ）が重なって届きます。** サーバは sequence_id で重複を除いていない
	// （2026-12-15 時点で ingestion に該当の処理が無い）。書くのは ack の**後**なので、
	// 古い値が残っても「重なって届く」側にしか外れず、送っていない分を飛ばす
	// ことはありません。
	cursorFile = "head.cursor"
	// recordHeader is the length prefix in front of each record.
	recordHeader = 8
	// unreadableAfterFailures / unreadableAfter: 先頭の segment がこの回数以上、
	// かつこの時間以上続けて読めなかったら、二度と読めないものとして脇へ退ける。
	// 回数だけだと、呼び手が詰めて呼んだときに一瞬のロック（ウイルス対策の走査
	// など）で退けてしまう。時間だけだと、1 回の失敗から 2 分後の 2 回目で退ける。
	unreadableAfterFailures = 5
	unreadableAfter         = 2 * time.Minute
	// unreadableSuffix: 脇へ退けた segment の名前の後ろに付ける。recover は .buf
	// しか拾わない。
	unreadableSuffix = ".unreadable"
)

// NewRingBuffer creates a new ring buffer backed by files in dir.
// maxMB limits total disk usage. Segments are stored as plaintext.
func NewRingBuffer(dir string, maxMB int) (*RingBuffer, error) {
	return newRingBuffer(dir, maxMB, nil)
}

// NewEncryptedRingBuffer creates a ring buffer that encrypts each segment
// with AES-256-GCM using the provided 32-byte key.
// Use crypto/sha256 or HKDF to derive the key from the agent ID.
func NewEncryptedRingBuffer(dir string, maxMB int, key []byte) (*RingBuffer, error) {
	return NewEncryptedRingBufferWithLegacy(dir, maxMB, key, nil)
}

// NewEncryptedRingBufferWithLegacy also accepts a key used **only to read**
// segments that an older agent wrote.
//
// 鍵を「agent ID からの導出」から「乱数 + keyfile」へ移すとき、**既にディスクに
// ある退避データは古い鍵で暗号化されています**。新しい鍵だけを渡すと、更新した
// 瞬間にそれが全部読めなくなります —— サーバに送れていないテレメトリが、
// 更新のたびに静かに消えるということです。
//
// 書くのは常に key です。legacy は復号の後退先にしか使いません。古い世代の
// segment が掃けたあとは、legacy を渡さなくなっても何も壊れません。
func NewEncryptedRingBufferWithLegacy(dir string, maxMB int, key, legacy []byte) (*RingBuffer, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("encryption key must be 32 bytes (got %d)", len(key))
	}
	if legacy != nil && len(legacy) != 32 {
		return nil, fmt.Errorf("legacy key must be 32 bytes (got %d)", len(legacy))
	}
	rb, err := newRingBuffer(dir, maxMB, key)
	if err != nil {
		return nil, err
	}
	rb.legacyKey = legacy
	return rb, nil
}

func newRingBuffer(dir string, maxMB int, key []byte) (*RingBuffer, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("create buffer dir: %w", err)
	}

	rb := &RingBuffer{
		dir:       dir,
		maxBytes:  int64(maxMB) * 1024 * 1024,
		maxFiles:  defaultMaxFiles,
		shrinkAt:  defaultShrinkAt,
		segTarget: defaultSegmentBytes,
		key:       key,
		segs:      map[uint64]*segMeta{},
		now:       time.Now,
	}

	// Recover state from existing files
	rb.recover()
	return rb, nil
}

// Write saves pre-serialized bytes to the buffer.
// The caller is responsible for serialization (use protojson.Marshal for proto messages).
// Returns an error if the disk write fails.
func (rb *RingBuffer) Write(data []byte) error {
	rb.mu.Lock()
	defer rb.mu.Unlock()

	payload := data
	if rb.key != nil {
		var err error
		payload, err = encryptGCM(rb.key, data)
		if err != nil {
			return fmt.Errorf("encrypt segment: %w", err)
		}
	}
	rec := make([]byte, recordHeader+len(payload))
	binary.LittleEndian.PutUint64(rec[:recordHeader], uint64(len(payload)))
	copy(rec[recordHeader:], payload)
	needed := int64(len(rec))
	rb.reindexLocked()

	// Make room by dropping oldest segments until the new record fits (or the buffer
	// is empty). Loop so the disk spool stays bounded under sustained pressure —
	// drop-oldest keeps accepting new events (never the run1-style "full → stop
	// writing" silent stall). An oversized single record (needed > maxBytes) empties
	// the buffer then writes anyway; the next Write reclaims it.
	//
	// ★追い出した分は telemetryloss に数える（2026-12-11）。数は record＝バッチの
	// 数で、イベント数ではない。segment には複数のバッチが入るので、segment の数
	// ではなく、その中でまだ送っていなかったバッチの数を数える。
	for rb.head < rb.tail && (rb.used.Load()+needed > rb.maxBytes ||
		(!rb.appendableLocked(needed) && rb.maxFiles > 0 && rb.tail-rb.head >= rb.maxFiles)) {
		discarded, _ := rb.removeHeadLocked()
		telemetryloss.Add(telemetryloss.SpoolEvictedBatches, uint64(discarded))
	}

	if rb.appendableLocked(needed) {
		m := rb.segs[rb.tail-1]
		if err := appendRecord(rb.segmentPath(rb.tail-1), rec, m); err != nil {
			rb.open = false // 次は新しい segment に書く
			return err
		}
		m.records++
		m.bytes += needed
	} else {
		path := rb.segmentPath(rb.tail)
		if err := createSegment(path, rec); err != nil {
			_ = os.Remove(path)
			return err
		}
		rb.segs[rb.tail] = &segMeta{records: 1, bytes: needed}
		rb.tail++
		rb.open = true
	}

	rb.used.Add(needed)
	rb.pending++
	if n := rb.tail - rb.head; n > rb.peakFiles {
		rb.peakFiles = n
	}
	return nil
}

// appendableLocked reports whether a record of `needed` bytes goes into segment
// tail-1 instead of a new one. 呼ぶ側が mu を持つこと。
func (rb *RingBuffer) appendableLocked(needed int64) bool {
	if !rb.open || rb.head >= rb.tail {
		return false
	}
	m := rb.segs[rb.tail-1]
	return m != nil && !m.torn && m.bytes+needed <= rb.segTarget
}

// ReadBatch reads up to n items from the head of the buffer.
// Items are NOT removed; call Ack() after successful delivery.
//
// 返す列は常に「まだ ack していない最も古い record」から**途切れずに**続きます。
// Ack(n) はそれを前提に、先頭から n 個を消します。
//
// ## 空の列を返すのは、送るものが無いときだけ
//
// 先頭の segment が一時的に読めない（開けない・件数を数えられない）ために
// 何も返せないときは、**空の列と一緒に誤りを返します**（技術見直し
// 2026-12-18 の B12）。以前は空の列と nil を返していたので、呼び手
// （drainBuffer）は「送るものが無い」と読んで戻り、**次に繋がり直すまで吐き
// 出しが止まり、ログにも何も出ません**でした。その segment が読めないままなら、
// 繋がり直しても毎回同じ所で止まります。
//
// 同じ segment が読めないまま unreadableAfterFailures 回以上・unreadableAfter
// 以上続いたら、二度と読めないものとして脇へ退けて（名前に .unreadable を
// 付ける）、数えてから先へ進みます。**一時的な失敗で捨てない**規則と、
// **1 本のために後ろを永久に止めない**規則の折り合いです。
func (rb *RingBuffer) ReadBatch(n int) ([][]byte, error) {
	rb.mu.Lock()
	defer rb.mu.Unlock()

	for {
		batch, stopErr := rb.readBatchLocked(n)
		if len(batch) > 0 || stopErr == nil {
			rb.failCount = 0
			return batch, nil
		}
		if !rb.noteHeadFailureLocked(stopErr) {
			return nil, fmt.Errorf("退避バッファの先頭 %s を読めません（%d 回目）: %w",
				filepath.Base(rb.segmentPath(rb.head)), rb.failCount, stopErr)
		}
		// 脇へ退けた。次の segment から読み直す。
	}
}

// readBatchLocked is ReadBatch without the failure bookkeeping. 返す列が空で
// stopErr が nil なら、送るものは残っていません。呼ぶ側が mu を持つこと。
func (rb *RingBuffer) readBatchLocked(n int) (batch [][]byte, stopErr error) {
	seq, idx := rb.head, rb.headRec

outer:
	for len(batch) < n && seq < rb.tail {
		if m := rb.segs[seq]; m != nil && m.unknown {
			if !rb.indexLocked(seq, m) {
				// 件数がまだ分からない。飛ばさずに止まる
				stopErr = fmt.Errorf("segment の件数を数えられません: %w", m.countErr)
				break
			}
			if seq == rb.head {
				idx = rb.headRec // 残しておいた送り済みの位置が、ここで効く
			}
		}
		recs, segErr := rb.readSegment(rb.segmentPath(seq))
		if errors.Is(segErr, fs.ErrNotExist) {
			// ファイルが無い。二度と現れないので、読めないのと同じに扱う。
			recs, segErr = nil, fmt.Errorf("%w: %v", ErrCorruptSegment, segErr)
		}
		if segErr != nil && !errors.Is(segErr, ErrCorruptSegment) {
			stopErr = segErr
			break // 直りうる失敗。捨てない
		}
		limit := len(recs)
		short := segErr != nil
		if m := rb.segs[seq]; m != nil {
			if m.records < limit {
				limit = m.records
			} else if limit < m.records {
				short = true // 記録より少ない＝どこかで切れている
			}
		}

		for ; idx < limit && len(batch) < n; idx++ {
			plain, err := rb.decode(recs[idx])
			if err != nil {
				// **head で止まっている、二度と読めない record は捨てて先へ進みます。**
				//
				// 以前（1 ファイル 1 バッチの頃）はここで break するだけでした。
				// Ack は head から順にしか消さず、送れなかったものは ack されない
				// ので、**head が 1 つ読めなくなると head が永久に進みません。**
				// 空の batch が返り続け、退避は詰まったまま、しかも無言です。
				//
				// 捨てるのは先頭のものだけです。返す分の後ろで壊れていたら、ここでは
				// 止めるだけにします —— ack されて先頭になった次の回に、同じ判断が
				// 当たります。**壊れていない record を跨いで捨てない**ための制約です。
				if len(batch) > 0 {
					break outer
				}
				rb.dropHeadRecordLocked(err)
				seq, idx = rb.head, rb.headRec
				continue outer
			}
			batch = append(batch, plain)
		}
		if len(batch) >= n {
			break
		}
		if len(batch) == 0 && seq == rb.head && idx >= limit && !short {
			// 先頭の segment に返す record が 1 つも無い（0 バイトのファイル）。
			// ★ここで seq だけ進めると、次の segment で捨てる判断が rb.head
			// （＝この空の segment）に当たり、別の record を捨てたと数える。
			rb.retireHeadLocked()
			seq, idx = rb.head, rb.headRec
			continue
		}
		if short {
			// この segment の残りは record にならない（途中で切れている）。
			if len(batch) > 0 {
				break
			}
			if segErr == nil {
				segErr = fmt.Errorf("%w: 記録より record が少ない", ErrCorruptSegment)
			}
			rb.dropHeadSegmentLocked(segErr)
			seq, idx = rb.head, rb.headRec
			continue
		}
		seq++
		idx = 0
	}

	return batch, stopErr
}

// noteHeadFailureLocked records that the head segment could not be read and,
// once it has failed often enough for long enough, sets it aside so that the
// segments behind it can drain. 脇へ退けたら true。呼ぶ側が mu を持つこと。
func (rb *RingBuffer) noteHeadFailureLocked(cause error) bool {
	now := rb.now()
	if rb.failCount == 0 || rb.failSeq != rb.head {
		rb.failSeq, rb.failCount, rb.failSince = rb.head, 0, now
	}
	rb.failCount++
	if rb.failCount < unreadableAfterFailures || now.Sub(rb.failSince) < unreadableAfter {
		return false
	}
	rb.setAsideHeadLocked(cause)
	rb.failCount = 0
	return true
}

// setAsideHeadLocked renames the head segment to <name>.unreadable, drops it from
// the buffer and counts what it held as lost. 呼ぶ側が mu を持つこと。
//
// **消さずに名前を変えます。** 読めない理由が権限やロックなら、後から人が
// 取り出せます。recover は .buf しか拾わないので、再起動しても戻りません。
// 名前を変えられなくても先へ進みます（ファイルは .buf のまま残り、次の起動で
// もう一度試されます）—— **1 本のために後ろを止め続けない**ことを優先します。
func (rb *RingBuffer) setAsideHeadLocked(cause error) {
	path := rb.segmentPath(rb.head)
	dest, renameErr := unusedSetAsideName(path)
	if renameErr == nil {
		renameErr = renameSegment(path, dest)
	}
	// ★名前を変えられなかったら、ファイルは消さずに残す（Codex の指摘、#2549）。
	// 消すと、回復できたはずのデータを「退けた」と言いながら失う。
	discarded, _ := rb.dropHeadLocked(renameErr == nil)
	if discarded < 1 {
		discarded = 1
	}
	rb.countUnreadableLocked(uint64(discarded))
	slog.Error("退避バッファの segment を読めないまま進めないので、脇へ退けました",
		"path", path, "to", dest, "records", discarded, "error", cause, "rename_error", renameErr,
		"累計", rb.corrupt.Load())
	rb.saveCursorLocked()
	rb.shrinkIfDrained()
}

// renameSegment is os.Rename; tests replace it to make setting aside fail.
var renameSegment = os.Rename

// unusedSetAsideName returns a name for setting path aside that no file has yet.
//
// ★**行き先の名前を固定しない**（Codex の指摘、#2549）。吐き切った後に再起動
// すると、recover は .unreadable を拾わずに seq を 0 から振り直すので、次に
// 退ける segment が前と同じ名前になる。os.Rename は行き先があれば置き換える
// （Linux も Windows も）ので、**前に退けたものを黙って消す**。
func unusedSetAsideName(path string) (string, error) {
	for i := 0; i < 10000; i++ {
		dest := path + unreadableSuffix
		if i > 0 {
			dest = fmt.Sprintf("%s.%d%s", path, i, unreadableSuffix)
		}
		if _, err := os.Lstat(dest); errors.Is(err, fs.ErrNotExist) {
			return dest, nil
		}
	}
	return "", fmt.Errorf("%s を退ける空いた名前がありません", path)
}

// countUnreadableLocked counts records lost because they could not be read, both
// locally (CorruptDropped) and toward the heartbeat's loss counter.
//
// ★**以前は CorruptDropped にしか数えていませんでした。** これは製品のどこからも
// 読まれていないので、壊れて捨てた分はサーバから見えませんでした（技術見直し
// 2026-12-18 の優先度 C「退避の破損分が欠落に数えられない」）。
func (rb *RingBuffer) countUnreadableLocked(n uint64) {
	rb.corrupt.Add(n)
	telemetryloss.Add(telemetryloss.SpoolUnreadableBatches, n)
}

// dropHeadRecordLocked skips the record at the read cursor and reports it.
// 呼ぶ側が mu を持つこと。
//
// **数えてから捨てます。** 記録の無い破棄は、未送信のイベントが消えたことを
// 誰にも伝えません。
func (rb *RingBuffer) dropHeadRecordLocked(cause error) {
	rb.headRec++
	rb.pending--
	rb.countUnreadableLocked(1)
	slog.Warn("退避バッファの record を捨てました（二度と読めないため）",
		"path", rb.segmentPath(rb.head), "record", rb.headRec-1, "error", cause, "累計", rb.corrupt.Load())
	if m := rb.segs[rb.head]; m == nil || rb.headRec >= m.records {
		rb.retireHeadLocked()
	}
	rb.saveCursorLocked()
}

// dropHeadSegmentLocked discards the rest of the head segment, which cannot be
// read, and reports it. 呼ぶ側が mu を持つこと。
func (rb *RingBuffer) dropHeadSegmentLocked(cause error) {
	path := rb.segmentPath(rb.head)
	discarded, _ := rb.removeHeadLocked()
	if discarded < 1 {
		discarded = 1 // record にならない残りも 1 と数える（0 と区別する）
	}
	rb.countUnreadableLocked(uint64(discarded))
	slog.Warn("退避バッファの segment の残りを捨てました（二度と読めないため）",
		"path", path, "records", discarded, "error", cause, "累計", rb.corrupt.Load())
	rb.shrinkIfDrained()
}

// retireHeadLocked removes a head segment whose records are all accounted for.
// 完全な record の後ろに切れた残りがあれば、それを数えて残します。
func (rb *RingBuffer) retireHeadLocked() {
	path := rb.segmentPath(rb.head)
	if _, torn := rb.removeHeadLocked(); torn {
		rb.countUnreadableLocked(1)
		slog.Warn("退避バッファの segment の末尾が途中で切れていました（その分を捨てました）",
			"path", path, "累計", rb.corrupt.Load())
	}
	rb.shrinkIfDrained()
}

// removeHeadLocked deletes the head segment and returns how many of its records
// had not been acked yet (and are therefore lost) and whether it had a torn tail.
// 数えるのは呼ぶ側です。呼ぶ側が mu を持つこと。
func (rb *RingBuffer) removeHeadLocked() (discarded int, torn bool) {
	return rb.dropHeadLocked(true)
}

// dropHeadLocked is removeHeadLocked; with deleteFile false the segment leaves
// the buffer but its file stays on disk (setAsideHeadLocked when the rename failed).
func (rb *RingBuffer) dropHeadLocked(deleteFile bool) (discarded int, torn bool) {
	if rb.head >= rb.tail {
		return 0, false
	}
	unknownLost := 0
	if m := rb.segs[rb.head]; m != nil {
		if !rb.indexLocked(rb.head, m) {
			// 数えられないまま消す（追い出し）。中身の数は分からないが、0 とは
			// 言わない —— 少なくとも 1 バッチは失ったと数える。pending には
			// 入っていないので引かない。
			rb.unknown--
			unknownLost = 1
		} else {
			discarded = m.records - rb.headRec
			if discarded < 0 {
				discarded = 0
			}
		}
		torn = m.torn
		rb.used.Add(-m.bytes)
		delete(rb.segs, rb.head)
	}
	if deleteFile {
		_ = os.Remove(rb.segmentPath(rb.head))
	}
	if rb.head == rb.tail-1 {
		rb.open = false
	}
	rb.head++
	rb.headRec = 0
	rb.pending -= discarded
	return discarded + unknownLost, torn
}

// CorruptDropped reports how many records were discarded as unreadable.
// 1 つの segment の、record にならない残りは 1 と数えます。
func (rb *RingBuffer) CorruptDropped() uint64 {
	return rb.corrupt.Load()
}

// Ack removes the first n items from the head (call after successful delivery).
func (rb *RingBuffer) Ack(n int) {
	rb.mu.Lock()
	defer rb.mu.Unlock()

	for n > 0 && rb.head < rb.tail {
		left := 0
		if m := rb.segs[rb.head]; m != nil {
			if !rb.indexLocked(rb.head, m) {
				break // ReadBatch はここを跨いで返さないので、届くはずがない
			}
			left = m.records - rb.headRec
		}
		if left > n {
			rb.headRec += n
			rb.pending -= n
			break
		}
		n -= left
		rb.headRec += left
		rb.pending -= left
		rb.retireHeadLocked()
	}
	rb.saveCursorLocked()
	rb.shrinkIfDrained()
}

// saveCursorLocked writes the read cursor (head segment, acked records in it).
// 失敗しても止めません —— 失うのは「重ならずに済む」ことだけです。
func (rb *RingBuffer) saveCursorLocked() {
	path := filepath.Join(rb.dir, cursorFile)
	if rb.headRec == 0 {
		_ = os.Remove(path)
		return
	}
	_ = os.WriteFile(path, []byte(fmt.Sprintf("%d %d\n", rb.head, rb.headRec)), 0600)
}

// loadCursorLocked restores the cursor saved by saveCursorLocked, if it still
// points at the head segment and fits inside it. 印が無いのは普通のこと（先頭の
// segment に送り済みの record が無い）なので誤りにしない。
func (rb *RingBuffer) loadCursorLocked() error {
	b, err := os.ReadFile(filepath.Join(rb.dir, cursorFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var seq uint64
	var rec int
	if _, err := fmt.Sscanf(string(b), "%d %d", &seq, &rec); err != nil {
		return fmt.Errorf("中身が「segment 件数」の形ではありません: %w", err)
	}
	rb.cursorSeq, rb.cursorRec = seq, rec
	rb.applyCursorLocked()
	return nil
}

// applyCursorLocked moves the read cursor to the saved one once the head
// segment's record count is known. 使うのは 1 度だけ。
func (rb *RingBuffer) applyCursorLocked() {
	if rb.cursorRec == 0 {
		return
	}
	m := rb.segs[rb.head]
	if m != nil && m.unknown {
		return // 数が分かってから確かめる
	}
	seq, rec := rb.cursorSeq, rb.cursorRec
	rb.cursorSeq, rb.cursorRec = 0, 0
	if seq != rb.head || m == nil || rec <= 0 || rec > m.records || rb.headRec != 0 {
		return // 古い・合わない印は使わない（重なって届く側に外す）
	}
	rb.headRec = rec
	rb.pending -= rec
}

// indexLocked counts the records of a segment whose count was unknown. 数え
// られたら true。呼ぶ側が mu を持つこと。
func (rb *RingBuffer) indexLocked(seq uint64, m *segMeta) bool {
	if !m.unknown {
		return true
	}
	records, torn, err := countSegment(rb.segmentPath(seq))
	if err != nil {
		m.countErr = err
		return false
	}
	m.records, m.torn, m.unknown, m.countErr = records, torn, false, nil
	rb.unknown--
	rb.pending += records
	if seq == rb.head {
		rb.applyCursorLocked()
	}
	return true
}

// reindexLocked retries counting every segment whose count is still unknown.
func (rb *RingBuffer) reindexLocked() {
	if rb.unknown == 0 {
		return
	}
	for seq := rb.head; seq < rb.tail; seq++ {
		if m := rb.segs[seq]; m != nil {
			rb.indexLocked(seq, m)
		}
	}
}

// shrinkIfDrained recreates the buffer directory once it has fully drained, IF it
// had grown large. ext4 never shrinks a directory in place, so a transient burst of
// many small segments (run1: 71k files) leaves the directory inode permanently
// bloated (~17MB) — wasting space and slowing recover()/ReadDir. Recreating the empty
// directory resets the inode and the sequence counters. Caller must hold rb.mu.
func (rb *RingBuffer) shrinkIfDrained() {
	if rb.head != rb.tail || rb.peakFiles < rb.shrinkAt {
		return
	}
	// ★脇へ退けた segment（.unreadable、名前を変えられずに残った .buf）が
	// あれば作り直さない（Codex の指摘、#2549）。RemoveAll はそれごと消す。
	// 作り直しは inode を縮めるための手当てで、見送っても動きは変わらない。
	if rb.holdsSetAsideLocked() {
		return
	}
	if err := os.RemoveAll(rb.dir); err != nil {
		return
	}
	if err := os.MkdirAll(rb.dir, 0700); err != nil {
		return
	}
	rb.head, rb.tail, rb.headRec = 0, 0, 0
	rb.used.Store(0)
	rb.pending = 0
	rb.segs = map[uint64]*segMeta{}
	rb.open = false
	rb.peakFiles = 0
	rb.unknown = 0
	rb.cursorSeq, rb.cursorRec = 0, 0
	rb.failCount = 0
}

// holdsSetAsideLocked reports whether the directory still holds segment files
// that are no longer in the buffer: set aside (.unreadable) or left behind as .buf
// because the rename failed. 読めなければ「ある」と答える（消さない側に倒す）。
func (rb *RingBuffer) holdsSetAsideLocked() bool {
	entries, err := os.ReadDir(rb.dir)
	if err != nil {
		return true
	}
	for _, e := range entries {
		if ext := filepath.Ext(e.Name()); ext == ".buf" || ext == unreadableSuffix {
			return true
		}
	}
	return false
}

// Len returns the number of buffered items (batches), not segments.
func (rb *RingBuffer) Len() int {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	rb.reindexLocked()
	// 数が分からない segment も 1 と数える。0 にすると、繋がり直したときに
	// 「送るものが無い」と読まれて送り出しが始まらない。
	return rb.pending + rb.unknown
}

// BytesUsed returns total disk usage in bytes.
func (rb *RingBuffer) BytesUsed() int64 {
	return rb.used.Load()
}

// ─── Internal helpers ─────────────────────────────────────────

func (rb *RingBuffer) segmentPath(seq uint64) string {
	return filepath.Join(rb.dir, fmt.Sprintf("%020d.buf", seq))
}

func createSegment(path string, rec []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(rec); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// appendRecord adds rec to the end of an existing segment. 失敗したら書きかけの
// 分を切り詰めて元の大きさに戻します —— 残すと、その後ろが読めなくなります。
// 戻せなかったら m.torn を立て、大きさを測り直します（追記はもうしません）。
func appendRecord(path string, rec []byte, m *segMeta) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	_, werr := f.Write(rec)
	if werr == nil {
		werr = f.Close()
	} else {
		if terr := f.Truncate(m.bytes); terr != nil {
			m.torn = true
			werr = errors.Join(werr, fmt.Errorf("書きかけの分を切り詰められません: %w", terr))
		}
		_ = f.Close()
	}
	if werr != nil && m.torn {
		if st, serr := os.Stat(path); serr == nil {
			m.bytes = st.Size()
		}
	}
	return werr
}

// decode decrypts one stored record (or returns it as is when unencrypted).
func (rb *RingBuffer) decode(payload []byte) ([]byte, error) {
	if rb.key == nil {
		return payload, nil
	}
	plain, err := decryptGCM(rb.key, payload)
	if err == nil {
		return plain, nil
	}
	// 古い鍵で書かれた segment かもしれません。**GCM は改竄と鍵違いを
	// 区別しないので**、ここで「鍵が違うだけ」と決めつけず、後退先でも
	// 開けなければ元の誤りを返します。
	if rb.legacyKey != nil {
		if plain, lerr := decryptGCM(rb.legacyKey, payload); lerr == nil {
			return plain, nil
		}
	}
	return nil, fmt.Errorf("%w: 復号できません: %v", ErrCorruptSegment, err)
}

// readSegment returns the stored (still encrypted) records of a segment, in order.
//
// 途中で record にならなくなったら、そこまでの record と、ErrCorruptSegment を
// 包んだ誤りを返します。開けない・測れないといった直りうる失敗は、印の無い
// 誤りを返します（record は返しません）。
func (rb *RingBuffer) readSegment(path string) ([][]byte, error) {
	f, err := openSegment(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	st, statErr := f.Stat()
	if statErr != nil {
		return nil, statErr
	}
	remaining := st.Size()

	var recs [][]byte
	for remaining > 0 {
		// **io.ReadFull です。`f.Read` ではありません。**
		//
		// `Read` は要求より少なく読んで nil を返してよい（契約上そうなっている）。
		// 短く読めた payload は復号に失敗するので、**健全な record が「壊れている」
		// と判定されます**。ReadBatch は壊れた record を捨てて先へ進むので、
		// ここを間違えると**正常なテレメトリを落とす**ことになります。
		var hdr [recordHeader]byte
		if _, err := io.ReadFull(f, hdr[:]); err != nil {
			return recs, fmt.Errorf("%w: ヘッダを読めません: %v", ErrCorruptSegment, err)
		}
		remaining -= recordHeader
		size := binary.LittleEndian.Uint64(hdr[:])

		// **長さを信じて確保しない。**
		//
		// size はファイルの中の 8 バイトそのものです。壊れたファイルが巨大な値を
		// 返すと `make([]byte, size)` が `makeslice: len out of range` で **panic し、
		// エージェントのプロセスが死にます**（Go は回復されない panic でプロセスを
		// 落とす）。ディスクの破損でも、書き込み中の電源断でも起こります。
		//
		// 実体より大きい長さはあり得ないので、ファイルの残りで上限を取ります。
		if remaining < 0 || size > uint64(remaining) {
			return recs, fmt.Errorf("%w: ヘッダの長さ %d がファイルの残り %d を超えています",
				ErrCorruptSegment, size, remaining)
		}

		payload := make([]byte, size)
		if _, err := io.ReadFull(f, payload); err != nil {
			// 途中で終わっている＝書き込み中に電源が落ちた等。二度と揃いません。
			return recs, fmt.Errorf("%w: 本体が %d バイトに足りません: %v", ErrCorruptSegment, size, err)
		}
		remaining -= int64(size)
		recs = append(recs, payload)
	}
	return recs, nil
}

// openSegment is os.Open; tests replace it to make a segment unreadable for a
// while（権限やロックで開けない状態は OS によって作り方が違うため）。
var openSegment = os.Open

// countSegment is countRecords; tests replace it to make a segment unreadable
// (開けない状態は OS によって作り方が違い、試験で再現しにくいため)。
var countSegment = countRecords

// countRecords walks the length prefixes of a segment without reading payloads.
//
// 長さがファイルの残りに合わない（＝record にならない）のは torn。開けない・
// 測れない・読めないのは err で返す —— **どちらも 0 件と言ってはいけない**
// （segMeta.unknown を参照）。
func countRecords(path string) (records int, torn bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, false, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return 0, false, err
	}
	remaining := st.Size()
	for remaining > 0 {
		var hdr [recordHeader]byte
		if remaining < recordHeader {
			return records, true, nil
		}
		// 残りが 8 バイト以上あると測ってから読むので、ここで落ちるのは
		// 入出力の失敗（読み途中で縮められた場合も含む）。切れた印にはしない。
		if _, err := io.ReadFull(f, hdr[:]); err != nil {
			return 0, false, err
		}
		remaining -= recordHeader
		size := binary.LittleEndian.Uint64(hdr[:])
		if size > uint64(remaining) {
			return records, true, nil
		}
		if _, err := f.Seek(int64(size), io.SeekCurrent); err != nil {
			return 0, false, err
		}
		remaining -= int64(size)
		records++
	}
	return records, false, nil
}

// ─── AES-256-GCM helpers ──────────────────────────────────────

// encryptGCM encrypts plaintext with AES-256-GCM.
// Output format: nonce (12 bytes) || ciphertext+tag.
func encryptGCM(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

// decryptGCM decrypts AES-256-GCM ciphertext produced by encryptGCM.
func decryptGCM(key, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < gcm.NonceSize() {
		return nil, fmt.Errorf("ciphertext too short")
	}
	nonce, ct := ciphertext[:gcm.NonceSize()], ciphertext[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ct, nil)
}

// recover rebuilds the in-memory index from the segment files on disk. The last
// segment is **not** reopened for appending (it may end in a torn write).
func (rb *RingBuffer) recover() {
	entries, err := os.ReadDir(rb.dir)
	if err != nil {
		return
	}

	var min, max uint64 = ^uint64(0), 0
	var total int64
	found := false

	for _, e := range entries {
		if filepath.Ext(e.Name()) != ".buf" {
			continue
		}
		var seq uint64
		if _, err := fmt.Sscanf(e.Name(), "%d.buf", &seq); err != nil {
			continue
		}
		if seq < min {
			min = seq
		}
		if seq > max {
			max = seq
		}
		m := &segMeta{}
		if info, err := e.Info(); err == nil {
			m.bytes = info.Size()
		}
		var cerr error
		m.records, m.torn, cerr = countSegment(filepath.Join(rb.dir, e.Name()))
		if cerr != nil {
			m.unknown, m.countErr = true, cerr
			rb.unknown++
			slog.Warn("退避バッファの segment の中身を数えられません（読めるようになったら数え直します）",
				"segment", e.Name(), "error", cerr)
		}
		rb.segs[seq] = m
		total += m.bytes
		rb.pending += m.records
		found = true
	}

	if found {
		rb.head = min
		rb.tail = max + 1
		rb.used.Store(total)
		if err := rb.loadCursorLocked(); err != nil {
			slog.Warn("退避バッファの送り済みの位置を読めません（先頭の segment の送り済みの分を重ねて送ることがあります）",
				"path", filepath.Join(rb.dir, cursorFile), "error", err)
		}
	}
}

// ─── Batch Metrics ────────────────────────────────────────────

// Metrics holds buffer statistics.
type Metrics struct {
	Buffered  int
	BytesUsed int64
	Timestamp time.Time
}

func (rb *RingBuffer) Metrics() Metrics {
	return Metrics{
		Buffered:  rb.Len(),
		BytesUsed: rb.BytesUsed(),
		Timestamp: time.Now(),
	}
}
