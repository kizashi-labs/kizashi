package transport

// アプリ層の受領通知（B13、技術見直し 2026-12-18）。
//
// stream.Send の nil は「HTTP/2 の送信窓に積んだ」であって「サーバが受け取った」
// ではない。サーバが読む前にストリームが切れると、その通は経路のどこかで消える。
// 以前はそこで手放していたので、次の 2 つが黙って失われていた:
//
//	1. 生きている送信（sendOneBatch）で、切断の直前に送った通
//	2. 退避の吐き出し（drainBuffer）で、送って退避から消した（Ack）通
//
// いまは送れた通をストリームごとの「受領待ち」に持ち、サーバが返す累計数
// （ServerCommand.batches_received）が届いたら手放す。ストリームが終わったら、
// 受領待ちに残った通を退避へ書き戻す（次の接続の drainBuffer が送り直す）。
//
// ★版の組み合わせ:
//
//	新 agent ＋ 新 server   ストリームを開くときに x-edr-batch-ack: 1 を付け、
//	                       応答ヘッダに同じキーが来たら受領待ちを使う
//	新 agent ＋ 古い server  応答ヘッダにキーが無い（古いサーバは最初の keepalive
//	                       でヘッダを出す）→ 従来どおり Send の成功で手放す。
//	                       ヘッダが来るまでの数秒は持っておき、その間に切れたら
//	                       書き戻す（重なって届くことはあるが失わない）
//	古い agent ＋ 新 server  メタデータを付けないので、サーバはヘッダも ack も
//	                       出さない（従来と同じ）
//
// ★重なり: サーバが受け取って処理した後、累計数が届く前に切れた通は送り直す
// ので、二重に届くことがある。失うより重なる方を選ぶ（drainBuffer の既存の方針
// と同じ）。NATS は Msg-ID で重なりを落とすが、events 表には 2 行入る。

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/edr-platform/agent/internal/telemetryloss"
	v1 "github.com/edr-platform/proto/agent/v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// ─── 通の ID（B13 (1) 二重に届かせない）────────────────────────
//
// 送り直した通をサーバが見分けられるように、transport が各通に一意の ID を
// 付ける。**新しい欄は足さず、既にある EventBatch.sequence_id に載せる**:
//
//   - 退避は protojson で書く。新しい欄を足すと、その退避を**古い agent
//     （更新に失敗して巻き戻った版）が読めずに捨てる**（protojson は知らない
//     欄でエラーになり、drainBuffer は「互換性の無い形式」として捨てる）。
//     sequence_id は最初からある欄なので、どの版でも読める
//   - サーバは sequence_id を一度も読んでいなかった（collector が埋める値は
//     プロセスごとに 0 から数える番号で、割った通どうしで同じになる）
//
// 古い番号と見分けるため、最上位ビットを「transport が付けた ID」の印にする。
// 次のビットは「一度送った（届いていたかもしれない）」の印で、サーバはこれが
// 立った通だけを照合する（ふだんの通には照合の費用を払わない）。
//
//	bit 63  batchIDAssigned  transport が付けた一意の ID（下位 62 ビットは乱数）
//	bit 62  batchIDResend    受領を確かめられないまま退避へ戻した通
const (
	batchIDAssigned uint64 = 1 << 63
	batchIDResend   uint64 = 1 << 62
)

// newBatchID は印付きの乱数 ID を返す。
func newBatchID() uint64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand は Go 1.24 以降失敗しない。念のため時刻で埋める。
		binary.LittleEndian.PutUint64(b[:], uint64(time.Now().UnixNano()))
	}
	return batchIDAssigned | (binary.LittleEndian.Uint64(b[:]) &^ (batchIDAssigned | batchIDResend))
}

// ensureBatchID は ID の無い通（古い agent が退避した通・大きさで割った通）に
// ID を付ける。既にあれば変えない —— 退避に戻しても同じ ID のまま送り直す。
func ensureBatchID(b *v1.EventBatch) {
	if b != nil && b.SequenceId&batchIDAssigned == 0 {
		b.SequenceId = newBatchID()
	}
}

// markResend は「届いていたかもしれない」印を付ける（ID がある通だけ）。
func markResend(b *v1.EventBatch) {
	if b != nil && b.SequenceId&batchIDAssigned != 0 {
		b.SequenceId |= batchIDResend
	}
}

// batchAckMDKey はストリームを開くときの要求と、サーバの応答ヘッダの両方に使う。
const batchAckMDKey = "x-edr-batch-ack"

// 受領待ちの上限。サーバは 1 通ずつ処理してから次を読むので、受領待ちは
// 通常 HTTP/2 の送信窓に収まる量しか溜まらない。超えたらサーバが ack を
// 返していない（壊れている）と見て繋ぎ直す（持っている分は書き戻す）。
const (
	maxInflightBatches = 4096
	maxInflightBytes   = 64 << 20
)

type ackMode int

const (
	ackModeUnknown ackMode = iota // 応答ヘッダをまだ見ていない。持っておく
	ackModeAcked                  // サーバが累計数を返す。届くまで持つ
	ackModeLegacy                 // 古いサーバ。Send の成功で手放す（従来どおり）
)

// inflight は 1 本のストリームの受領待ち。
type inflight struct {
	mu      sync.Mutex
	mode    ackMode
	closed  bool
	base    uint64 // pending[0] より前に送った通の数（= 手放した数）
	pending []*v1.EventBatch
	bytes   int
	// journaled[i] は pending[i] を journal に書けたか（batch_journal.go）。
	journaled []bool
	// journal は受領待ちに入れる通を journal に書く（nil なら書かない）。
	journal func(*v1.EventBatch) bool
}

// add は送れた通を受領待ちに積む。closed なら false（呼び手が退避へ書く）。
// overflow は上限を超えたこと（呼び手が繋ぎ直す）。
func (f *inflight) add(b *v1.EventBatch) (ok, overflow bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return false, false
	}
	if f.mode == ackModeLegacy {
		return true, false
	}
	f.pending = append(f.pending, b)
	f.journaled = append(f.journaled, f.journal != nil && f.journal(b))
	f.bytes += proto.Size(b)
	return true, len(f.pending) > maxInflightBatches || f.bytes > maxInflightBytes
}

// dropFrontLocked は先頭から k 通を手放し、そのうち journal に書いてあった数を返す。
func (f *inflight) dropFrontLocked(k int) (journaled int) {
	for i := 0; i < k; i++ {
		if f.journaled[i] {
			journaled++
		}
		f.bytes -= proto.Size(f.pending[i])
		f.pending[i] = nil
	}
	f.pending = f.pending[k:]
	f.journaled = f.journaled[k:]
	f.base += uint64(k)
	return journaled
}

// setMode は応答ヘッダを読んだ結果を入れる。古いサーバなら持っていた分を手放す。
// setMode は受領を返すかを決める。古いサーバ（legacy）なら持っていた分を
// 手放し、そのうち journal に書いてあった数を返す。
func (f *inflight) setMode(m ackMode) (journaled int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || f.mode != ackModeUnknown {
		return 0
	}
	f.mode = m
	if m == ackModeLegacy {
		return f.dropFrontLocked(len(f.pending))
	}
	return 0
}

// ack はサーバが返した累計数まで手放す。
// ack は累計 n 通まで受領されたとして手放し、そのうち journal に書いてあった
// 数を返す。
func (f *inflight) ack(n uint64) (journaled int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.mode != ackModeAcked || f.base >= n {
		return 0
	}
	k := len(f.pending)
	if d := n - f.base; d < uint64(k) {
		k = int(d)
	}
	return f.dropFrontLocked(k)
}

// close は受領待ちを閉じ、まだ受領されていない通を返す。
func (f *inflight) close() []*v1.EventBatch {
	out, _ := f.closeJournaled()
	return out
}

// closeJournaled は受領待ちを閉じ、手放した通と、そのうち journal に書いて
// あった数を返す。
func (f *inflight) closeJournaled() ([]*v1.EventBatch, int) {
	out, flags := f.closeJournaledFlags()
	return out, countTrue(flags)
}

// closeJournaledFlags は受領待ちを閉じ、手放した通と、それぞれを journal に
// 書いたかを返す。
func (f *inflight) closeJournaledFlags() ([]*v1.EventBatch, []bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	out, flags := f.pending, f.journaled
	f.pending, f.journaled, f.bytes = nil, nil, 0
	return out, flags
}

func countTrue(bs []bool) int {
	n := 0
	for _, b := range bs {
		if b {
			n++
		}
	}
	return n
}

func (f *inflight) pendingLen() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.pending)
}

// ackModeFromHeader は応答ヘッダから受領通知の有無を読む。
func ackModeFromHeader(md metadata.MD) ackMode {
	if v := md.Get(batchAckMDKey); len(v) > 0 && v[0] == "1" {
		return ackModeAcked
	}
	return ackModeLegacy
}

func (c *GRPCClient) inflightFor(stream v1.IngestionService_EventStreamClient) *inflight {
	if v, ok := c.inflights.Load(stream); ok {
		return v.(*inflight)
	}
	return nil
}

// sendTracked は 1 通を送り、送れたらそのストリームの受領待ちに積む。
//
// 積むのは sendWithWatchdog の中（sendMu を持ったまま）なので、受領待ちの
// 並びは送った順と一致する。サーバの累計数はこの順で数える。
func (c *GRPCClient) sendTracked(stream v1.IngestionService_EventStreamClient, batch *v1.EventBatch) error {
	ensureBatchID(batch)
	fl := c.inflightFor(stream)
	var orphan, overflow bool
	err := c.sendWithWatchdog(func() error {
		if err := stream.Send(batch); err != nil {
			return err
		}
		if fl == nil {
			orphan = true
			return nil
		}
		ok, over := fl.add(batch)
		orphan, overflow = !ok, over
		return nil
	})
	if err != nil {
		return err
	}
	if orphan {
		// ストリームは既に終わり、受領待ちは書き戻し済み。この通は受け取られた
		// か分からないので退避へ書く（サーバは ID で重なりを落とす）。
		markResend(batch)
		if bufErr := c.bufferBatch(batch); bufErr != nil {
			telemetryloss.Add(telemetryloss.SendFailedEvents, uint64(len(batch.GetEvents())))
			c.requeueAcks(batch.GetAcks())
		}
	}
	if overflow {
		slog.Warn("サーバが受領を返さないまま受領待ちが上限を超えました。繋ぎ直します",
			"max_batches", maxInflightBatches, "max_bytes", maxInflightBytes)
		c.signalDisconnect()
	}
	return nil
}

// rebufferUnsent は吐き出しで送れなかった通を退避へ書き直し、元の記録（orig）が
// まだ先頭に残っていればそれを外す（RingBuffer.ReplaceHead）。先頭（送信に失敗
// した通）には ID と送り直しの印を付ける。err を返したときも元の記録は残っている。
func (c *GRPCClient) rebufferUnsent(orig []byte, parts []*v1.EventBatch) error {
	recs := make([][]byte, 0, len(parts))
	for i, p := range parts {
		if i == 0 {
			ensureBatchID(p)
			markResend(p)
		}
		data, err := protojson.Marshal(p)
		if err != nil {
			return fmt.Errorf("通を JSON にできません: %w", err)
		}
		recs = append(recs, data)
	}
	_, err := c.buffer.ReplaceHead(orig, recs)
	return err
}

// retireStream はストリームの受領待ちを閉じ、受領されていない通を退避へ戻す。
func (c *GRPCClient) retireStream(stream v1.IngestionService_EventStreamClient) {
	if stream == nil {
		return
	}
	v, ok := c.inflights.LoadAndDelete(stream)
	if !ok {
		return
	}
	fl := v.(*inflight)
	unacked, flags := fl.closeJournaledFlags()
	// journal から外すのは退避へ書き戻した後（間で落ちても、次に起きたとき
	// journal から移す。同じ ID ＋印なのでサーバが二重を落とす）。
	// ★書き戻せなかった通から後ろは外さない（Codex の指摘）。journal にしか
	// 残っていない通が消える。外さずに残したら、この回はもう journal を使わない
	// （残りのある journal に足すと、受領のたびに外すのが先頭の残りになる）。
	// 残りは次に起きたときに移す。
	release, failed := 0, false
	defer func() {
		c.journalRelease(release)
		if failed && release < countTrue(flags) {
			c.journal.Store(nil)
			slog.Warn("受領待ちを退避へ書き戻せませんでした。journal に残し、この回は journal を使いません（次に起きたときに移します）")
		}
	}()
	if len(unacked) == 0 {
		return
	}
	lost := 0
	for i, b := range unacked {
		// 届いていたかもしれない。サーバは印の立った通を ID で照合し、
		// 既に保存した通なら数えるだけにする。
		markResend(b)
		if err := c.bufferBatch(b); err != nil {
			lost += len(b.GetEvents())
			c.requeueAcks(b.GetAcks())
			failed = true
		} else if !failed && flags[i] {
			release++
		}
	}
	if lost > 0 {
		telemetryloss.Add(telemetryloss.SendFailedEvents, uint64(lost))
	}
	slog.Warn("サーバが受領を返す前にストリームが終わりました。受領されていない通を退避へ戻します",
		"batches", len(unacked), "lost_events", lost)
}
