// Package collector provides event collection components for the EDR agent.
// fim_collector.go implements File Integrity Monitoring (FIM) via SHA-256 polling.
// No inotify/cgo is used — the collector hashes watched files on a configurable
// interval and emits an event whenever a hash changes, a file is created, or a
// file is deleted.
package collector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/edr-platform/agent/internal/telemetry"
	v1 "github.com/edr-platform/proto/agent/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// fimSensor は telemetry に登録する名前です。
const fimSensor = "fim"

// FIMRule describes a path to watch and optional exclusion glob patterns.
type FIMRule struct {
	// Path is the file or directory to monitor.
	Path string
	// Recursive, when true, descends into sub-directories.
	Recursive bool
	// Exclude is a list of glob patterns (matched against the full file path).
	// Files that match any pattern are silently skipped.
	Exclude []string
}

// FIMCollector polls a set of paths on a fixed interval, hashes each file with
// SHA-256, and sends a fim_change event whenever the hash differs from the
// previous scan (or when files appear / disappear).
type FIMCollector struct {
	sender   EventSender
	agentID  string
	rules    []FIMRule
	interval time.Duration
	// hashes maps absolute file path → last known SHA-256 hex string.
	// An entry with value "" means the file existed but could not be read.
	hashes map[string]string

	// unreadable — 今このスキャンで開けなかったパス。
	//
	// **「変更なし」と「読めなかった」は別の事実です。** FIM が何も
	// 言わないことは、画面では「そのファイルは変わっていない」と読まれ
	// ます。読みに行けなかった場合も、今までまったく同じ姿でした。
	unreadable map[string]struct{}

	// blocked — 見に行けなかった監視対象のルート。
	//
	// 存在しないのではなく、**stat / walk が失敗した**パスです。この
	// 区別が要るのは削除判定のためです —— 見に行けなかっただけの
	// ディレクトリ配下のファイルを「削除された」と報告すると、
	// `/usr/bin` の1回の失敗で 1000 件以上の偽の削除が出ます。
	blocked []string

	// meta — 前回ハッシュを計算したときのサイズと更新時刻。
	//
	// ★**変わっていないファイルを毎回読み直さない。** 以前は 60 秒ごとに
	// 全対象を開いて SHA-256 を計算し直していた。Windows の既定の対象
	// （System32 直下 3,955 件＋SysWOW64 直下 2,622 件＝2.61 GB）を毎分読み、
	// 検証端末 ENDPOINT-02 でエージェントの読み込みが 62 時間で 9,747 GB、
	// CPU が 1 コアの 148%（2 コアの端末の約 74%）に張り付いていた
	// （2026-10-18 実測。FIM が無効の ENDPOINT-01 は 14%）。
	//
	// サイズと更新時刻が前回と同じなら前回のハッシュを使い、変わったものだけ
	// 読む。タイムスタンプを戻して中身だけ書き換える改ざんは、fullEvery ごとの
	// 全件の計算し直しで拾う（Tripwire / OSSEC と同じ考え方）。
	meta map[string]fileMeta
	// lastFull — 最後に全件を計算し直した時刻。fullEvery — その間隔。
	lastFull  time.Time
	fullEvery time.Duration
	// now は試験で差し替える。
	now func() time.Time
}

// fileMeta is the cheap fingerprint checked before re-hashing a file.
type fileMeta struct {
	size    int64
	modTime int64 // UnixNano
}

// fimFullRehashEvery is how often every watched file is re-hashed regardless of
// its size / mtime (catches content changes with a restored timestamp).
const fimFullRehashEvery = 6 * time.Hour

// statFn is the stat the collector calls (swapped in tests).
var statFn = os.Stat

// ensureMetaState fills fields a struct literal may leave zero. fullEvery 0
// means "re-hash everything every scan" (the behaviour before meta existed).
func (f *FIMCollector) ensureMetaState() {
	if f.meta == nil {
		f.meta = make(map[string]fileMeta)
	}
	if f.now == nil {
		f.now = time.Now
	}
}

func metaOf(p string) (fileMeta, bool) {
	fi, err := statFn(p)
	if err != nil || !fi.Mode().IsRegular() {
		return fileMeta{}, false
	}
	return fileMeta{size: fi.Size(), modTime: fi.ModTime().UnixNano()}, true
}

// NewFIMCollector creates a FIMCollector with the platform default rules.
// interval controls how often paths are scanned; pass 0 to use 60s.
func NewFIMCollector(sender EventSender, agentID string, interval time.Duration) *FIMCollector {
	if interval <= 0 {
		interval = 60 * time.Second
	}
	return &FIMCollector{
		sender:     sender,
		agentID:    agentID,
		rules:      defaultFIMRules(),
		interval:   interval,
		hashes:     make(map[string]string),
		meta:       make(map[string]fileMeta),
		fullEvery:  fimFullRehashEvery,
		now:        time.Now,
		unreadable: make(map[string]struct{}),
	}
}

// AddRule appends an extra FIMRule at runtime (e.g. from server-pushed config).

// ancestorIsNotADirectory reports whether the reason we could not stat path is
// that something along the way is a FILE, not that path is absent.
//
// **os.IsNotExist だけでは足りない。** POSIX はこの場合 ENOTDIR を返すので
// 「無い」と区別が付くが、Windows は ERROR_PATH_NOT_FOUND を返し、Go は
// これを IsNotExist(true) に写す。つまり同じ状況が Linux では「見に行けない」、
// Windows では「無い」に見える。
//
// 「無い」と読むと配下のファイルが currentSet から落ち、**見に行けなかった
// だけで一斉削除として報告される** —— 監視対象が消されたのか、経路が
// 差し替わっただけなのかを取り違える。祖先を辿って確かめる。
func ancestorIsNotADirectory(path string) bool {
	for {
		parent := filepath.Dir(path)
		if parent == path {
			return false
		}
		info, err := os.Lstat(parent)
		if err == nil {
			return !info.IsDir()
		}
		if !os.IsNotExist(err) {
			// 見に行けない祖先。これも「無い」ではない。
			return true
		}
		path = parent
	}
}

func (f *FIMCollector) AddRule(r FIMRule) {
	f.rules = append(f.rules, r)
}

// Run blocks until ctx is cancelled, scanning watched paths every interval.
func (f *FIMCollector) Run(ctx context.Context) {
	// Perform an initial scan to seed the hash map (no events emitted).
	f.seedHashes()

	ticker := time.NewTicker(f.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			f.scan(ctx)
		}
	}
}

// seedHashes performs the first scan without emitting events, establishing
// the baseline state for subsequent comparisons.
func (f *FIMCollector) seedHashes() {
	f.ensureMetaState()
	paths := f.expandRules()
	f.lastFull = f.now()
	for _, p := range paths {
		m, mok := metaOf(p)
		h, err := hashFileFn(p)
		if err != nil {
			// Permission errors etc. — record empty string as sentinel.
			f.hashes[p] = ""
			f.unreadable[p] = struct{}{}
			continue
		}
		f.hashes[p] = h
		if mok {
			f.meta[p] = m
		}
	}
	f.reportCoverage()
}

// reportCoverage — 見に行けなかった対象を、端末の外に出します。
//
// **ログに1行出すだけでは足りません。** このキャンペーンで直してきた
// 形と同じで、agent のローカルログは SOC の画面に出ません。読めなかった
// ファイルがあるあいだ、FIM は「変更なし」と見分けがつかない沈黙を返し
// 続けます。
//
// 存在しないパスは数えません。**`/etc/ld.so.preload` が無いのは正常で、
// 攻撃はそれを「作る」ことです** —— 作られれば created で出ます。
// ここで報告するのは「見に行ったのに読めなかった」ものだけです。
func (f *FIMCollector) reportCoverage() {
	if len(f.unreadable) == 0 && len(f.blocked) == 0 {
		// 健全なときは登録しません。**FIM は設計上ポーリングであって、
		// 劣化ではありません。** ここで poll を登録すると、全 Linux 端末の
		// 集約が poll に倒れ、本物の劣化がその中に埋もれます。
		//
		// 前回の失敗は消します。**直らない赤は、赤でないのと同じです。**
		telemetry.Forget(fimSensor)
		return
	}
	telemetry.Set(fimSensor, telemetry.ModeFailed,
		fmt.Sprintf("読めないファイル %d 件 / 見に行けない対象 %d 件",
			len(f.unreadable), len(f.blocked)))
	slog.Warn("[fim] 監視対象の一部を見られていません。"+
		"**この範囲では「変更なし」と「見ていない」の区別がつきません**",
		"unreadable", len(f.unreadable), "blocked", len(f.blocked))
}

// scan compares current file hashes with the previous scan and emits events.
func (f *FIMCollector) scan(ctx context.Context) {
	current := f.expandRules()
	currentSet := make(map[string]struct{}, len(current))
	for _, p := range current {
		currentSet[p] = struct{}{}
	}

	// 全件を計算し直す周回か（タイムスタンプを戻した改ざんを拾う）。
	f.ensureMetaState()
	now := f.now()
	full := now.Sub(f.lastFull) >= f.fullEvery
	if full {
		f.lastFull = now
	}

	// Check for modified / created files.
	for _, p := range current {
		m, mok := metaOf(p)
		if !full && mok {
			if prevMeta, ok := f.meta[p]; ok && prevMeta == m {
				if prev, known := f.hashes[p]; known && prev != "" {
					// サイズも更新時刻も前回と同じ。読み直さない。
					delete(f.unreadable, p)
					continue
				}
			}
		}
		h, err := hashFileFn(p)
		if err != nil {
			if !os.IsPermission(err) && !os.IsNotExist(err) {
				slog.Warn("[fim] ファイルハッシュ取得失敗", "path", p, "error", err)
			} else if os.IsPermission(err) {
				slog.Warn("[fim] ファイル読み取り権限なし", "path", p)
			}
			f.unreadable[p] = struct{}{}
			// **前回のハッシュは残します。**
			//
			// 以前はここで無条件に "" を書いていました。基準値が消えるので、
			// あとで読めるように戻ったとき —— 中身がまったく同じでも ——
			// `prev("") != h` となって「変更」が上がります。`/etc/shadow`
			// のような、いちばん信用されている経路での偽陽性です。
			// 中身が本当に変わっていた場合も、`old_hash` が空になるので
			// 「何から何に変わったか」が分からなくなります。
			//
			// 一度も読めていないパスにだけ番人役の "" を置きます
			// （seedHashes と同じ意味）。
			if _, known := f.hashes[p]; !known {
				f.hashes[p] = ""
			}
			continue
		}
		delete(f.unreadable, p)

		prev, known := f.hashes[p]
		if !known {
			// File did not exist in last scan — created.
			f.emitEvent(ctx, p, "created", "", h)
		} else if prev != h {
			// Hash changed — modified (or previously unreadable and now readable).
			f.emitEvent(ctx, p, "modified", prev, h)
		}
		f.hashes[p] = h
		if mok {
			f.meta[p] = m
		} else {
			delete(f.meta, p)
		}
	}

	// Check for deleted files (were in previous scan, not in current).
	for p, prevHash := range f.hashes {
		if _, exists := currentSet[p]; exists {
			continue
		}
		// **見に行けなかっただけのパスを「削除」と言いません。**
		//
		// currentSet は expandRules が作ります。stat や walk が失敗した
		// 対象は、以前そこで黙って continue していたので、配下のファイルが
		// まるごと currentSet から落ちました。すると このループが全部を
		// 「削除された」として送り、基準値まで消します。次のスキャンでは
		// それが全部「作成された」として上がります。
		//
		// `/usr/bin` の1回の失敗で、この端末では **1065 件の偽の削除 →
		// 1065 件の偽の作成** になります。実際には何も起きていません。
		if f.isBlocked(p) {
			continue
		}
		f.emitEvent(ctx, p, "deleted", prevHash, "")
		delete(f.hashes, p)
		delete(f.unreadable, p)
		delete(f.meta, p)
	}

	f.reportCoverage()
}

// markBlocked records base as a watch target this scan could not look at, in
// both the configured form and the resolved form.
//
// ★ **両方の形で控える。** ディレクトリの走査は根を実体に解決してから歩き、
// 配下を実体側のパスで記録する（#1328。`/bin` と `/usr/bin` を二重に数えない
// ため）。設定どおりのパスだけを控えると、実体側のパスで記録した基準値が
// isBlocked に当たらず、根が一時的に見えなくなっただけで**全部が削除として
// 上がる**。2026-10-01 の Windows CI で実際に出た（8.3 短縮名 `RUNNER~1` が
// 実体の `runneradmin` に解決されていた）。Linux でも、symlink を祖先に持つ
// 監視対象で同じ形になる。
func (f *FIMCollector) markBlocked(base string) {
	f.blocked = append(f.blocked, base)
	if r := resolveExistingPrefix(base); r != base {
		f.blocked = append(f.blocked, r)
	}
}

// resolveExistingPrefix resolves symlinks (and, on Windows, 8.3 short names)
// in the longest existing prefix of p and re-attaches the rest.
//
// 見に行けない根は、それ自体を EvalSymlinks できない（stat が失敗している）。
// 親を辿って、解決できたところまでを実体に直す。どこも解決できなければ p を
// そのまま返す。
func resolveExistingPrefix(p string) string {
	var rest []string
	cur := p
	for {
		if r, err := filepath.EvalSymlinks(cur); err == nil {
			for i := len(rest) - 1; i >= 0; i-- {
				r = filepath.Join(r, rest[i])
			}
			return r
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return p
		}
		rest = append(rest, filepath.Base(cur))
		cur = parent
	}
}

// isBlocked reports whether p sits under a watch target this scan could not
// look at (as opposed to one that is confirmed absent).
func (f *FIMCollector) isBlocked(p string) bool {
	for _, base := range f.blocked {
		if p == base || strings.HasPrefix(p, base+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// expandRules walks all FIMRules and returns the full list of file paths to
// be scanned this tick.  Directories are walked; exclusion patterns are applied.
func (f *FIMCollector) expandRules() []string {
	var paths []string
	seen := make(map[string]struct{})
	// **毎回作り直します。** 前回見に行けなかったものを持ち越すと、
	// 権限が戻ったあとも削除が永久に報告されなくなります。
	f.blocked = nil

	addPath := func(p string, exclude []string) {
		if isExcluded(p, exclude) {
			return
		}
		if _, dup := seen[p]; dup {
			return
		}
		seen[p] = struct{}{}
		paths = append(paths, p)
	}

	for _, rule := range f.rules {
		// A rule Path may contain shell-glob metacharacters (e.g.
		// "/home/*/.ssh/authorized_keys") so a single rule covers every user's
		// home without hard-coding usernames. Glob expands only to paths that
		// currently exist; a file that appears later (an attacker creating
		// authorized_keys) is picked up on the next scan and reported as
		// "created" by scan(). Non-glob paths pass through unchanged.
		for _, base := range expandGlob(rule.Path) {
			info, err := os.Stat(base)
			if err != nil {
				// **「無い」と「見に行けない」を分けます。**
				//
				// 以前はどちらも黙って continue でした。無いのは正常です
				// —— `/etc/ld.so.preload` が無いのが普通で、攻撃はそれを
				// 作ることです（作られれば次のスキャンで created が出ます）。
				//
				// それ以外の失敗は「見に行ったのに見られなかった」です。
				// 黙って飛ばすと、配下のファイルが currentSet から落ちて
				// 削除として報告され、基準値まで消えます。
				if !os.IsNotExist(err) || ancestorIsNotADirectory(base) {
					f.markBlocked(base)
					slog.Warn("[fim] 監視対象を見に行けません。"+
						"**この配下は「変更なし」ではなく「見ていない」です**",
						"path", base, "error", err)
				}
				continue
			}

			if !info.IsDir() {
				addPath(base, rule.Exclude)
				continue
			}

			// Directory — walk it.
			//
			// **root が symlink のときは実体に解決してから歩く。**
			// `os.Stat` は symlink を辿るのでここまで来られるが、
			// `filepath.WalkDir` は辿らない —— root を `os.Lstat` で見るため、
			// symlink は「ディレクトリではないもの」として walkFn に渡り、
			// ファイルとしてハッシュ計算に回る。開く側 (`os.Open`) は辿るので
			// 開いた先はディレクトリになり、`read /bin: is a directory` で
			// 永久に失敗する。
			//
			// `/bin` と `/sbin` は usrmerge のディストリ（RHEL 10、近年の
			// Debian / Ubuntu）では `/usr/bin` `/usr/sbin` への symlink で、
			// 既定の監視対象に入っている。実測 (2026-09-28、検証環境の RHEL):
			// 60 秒ごとに unreadable=2 が立ち続け、**telemetry_mode が恒久的に
			// failed** になっていた。そうなると本当に読めないファイルが出ても
			// 区別が付かない（件数が 2 から 3 に変わるだけ）。
			//
			// 解決するのは root 自体の symlink だけ（resolveRootLink）。
			// filepath.EvalSymlinks はパス全体を正規化し、Windows では 8.3 の
			// 短い名前（C:\Users\RUNNER~1）を長い名前に書き換える。そうすると
			// 走査で記録するパスが、ルールに書かれた綴りや「見に行けなかった」
			// 範囲（blocked）の綴りと食い違い、イベントが別のパスで出て、
			// 見に行けなかっただけの配下を削除として報告する（2026-10-01、
			// Windows の CI で FIM の検査 6 本が落ちて見つかった）。
			walkRoot := resolveRootLink(base)

			walkFn := func(path string, d os.DirEntry, walkErr error) error {
				if walkErr != nil {
					slog.Warn("[fim] ディレクトリ走査エラー", "path", path, "error", walkErr)
					// 走査に失敗した枝の配下も「見ていない」です。
					// 削除として報告しないよう控えておきます。
					if !os.IsNotExist(walkErr) || ancestorIsNotADirectory(path) {
						f.blocked = append(f.blocked, path)
					}
					return nil // keep walking
				}
				if d.IsDir() {
					if !rule.Recursive && path != walkRoot {
						return filepath.SkipDir
					}
					return nil
				}
				addPath(path, rule.Exclude)
				return nil
			}

			if err := filepath.WalkDir(walkRoot, walkFn); err != nil {
				slog.Warn("[fim] WalkDir エラー", "path", walkRoot, "error", err)
			}
		}
	}

	return paths
}

// maxRootLinkHops bounds resolveRootLink, so a symlink loop cannot hang the scan.
const maxRootLinkHops = 40

// resolveRootLink follows p while p itself is a symlink and returns where it
// ends. Unlike filepath.EvalSymlinks it leaves the rest of the path as written:
// ancestors are not resolved and, on Windows, 8.3 short names are not expanded.
// A relative link target is taken relative to the link's own directory, so
// /bin -> usr/bin becomes /usr/bin, the same spelling a rule for /usr/bin
// walks; the two rules then list each file once.
//
// 字句で組んだ行き先は、実体と食い違うことがある。相対の行き先の `..` を
// カーネルは実体の親で辿るが、ここでは名前の上で畳む（/opt が symlink のとき、
// /opt/app -> ../data の実体は /opt の実体の隣で、字句の /data ではない）。
// 食い違うと、そのルールは何も見ないか、別の中身を見る。字句の結果が symlink
// でなく、p と同じ実体のときだけそれを使い、それ以外（食い違い、Readlink の
// 失敗で symlink のまま残った場合）は filepath.EvalSymlinks の名前で歩く ——
// 綴りは揃わないが、見る中身は正しい。
func resolveRootLink(p string) string {
	lexical := p
	for i := 0; i < maxRootLinkHops; i++ {
		fi, lErr := os.Lstat(lexical)
		if lErr == nil && fi.Mode()&os.ModeSymlink != 0 {
			if target, rErr := os.Readlink(lexical); rErr == nil {
				if !filepath.IsAbs(target) {
					target = filepath.Join(filepath.Dir(lexical), target)
				}
				lexical = filepath.Clean(target)
				continue
			}
		}
		break
	}
	if lexical == p || (!isSymlink(lexical) && sameFile(lexical, p)) {
		return lexical
	}
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return resolved
	}
	// 解決できない（壊れたリンクなど）。続く WalkDir の walkErr が blocked に控える。
	return p
}

func isSymlink(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.Mode()&os.ModeSymlink != 0
}

// sameFile は、a と b が（symlink を辿った先で）同じ実体か。
func sameFile(a, b string) bool {
	ai, aErr := os.Stat(a)
	bi, bErr := os.Stat(b)
	return aErr == nil && bErr == nil && os.SameFile(ai, bi)
}

// expandGlob returns the concrete paths a rule Path refers to. If the path
// contains glob metacharacters it is expanded with filepath.Glob (empty result
// when nothing matches); otherwise the literal path is returned as-is.
func expandGlob(p string) []string {
	if !strings.ContainsAny(p, "*?[") {
		return []string{p}
	}
	matches, err := filepath.Glob(p)
	if err != nil || len(matches) == 0 {
		return nil
	}
	return matches
}

// fimChangePayload is JSON-serialised into the event ID field.
type fimChangePayload struct {
	Path       string `json:"path"`
	ChangeType string `json:"change_type"` // created | modified | deleted
	OldHash    string `json:"old_hash,omitempty"`
	NewHash    string `json:"new_hash,omitempty"`
}

// emitEvent constructs and sends a single FIM change event.
func (f *FIMCollector) emitEvent(ctx context.Context, path, changeType, oldHash, newHash string) {
	payload := fimChangePayload{
		Path:       path,
		ChangeType: changeType,
		OldHash:    oldHash,
		NewHash:    newHash,
	}
	data, err := json.Marshal(payload)
	if err != nil {
		slog.Warn("[fim] イベントのシリアライズに失敗しました", "path", path, "error", err)
		return
	}

	// Encode as "fim_change:<uuid>:<json>" into the ID field — same pattern as
	// resource_collector.go which stores structured data in the event ID.
	eventID := fmt.Sprintf("fim_change:%s:%s", newEventID(), string(data))

	evt := &v1.Event{
		Id:        eventID,
		Timestamp: timestamppb.New(time.Now()),
		Type:      v1.EventType_EVENT_TYPE_FILE,
	}

	batch := &v1.EventBatch{
		AgentId: f.agentID,
		Events:  []*v1.Event{evt},
	}

	if err := f.sender.SendEvents(ctx, batch); err != nil {
		slog.Warn("[fim] イベント送信失敗", "path", path, "change", changeType, "error", err)
	} else {
		slog.Info("[fim] ファイル変更を検出しました",
			"path", path,
			"change", changeType,
		)
	}
}

// ── Helpers ───────────────────────────────────────────────────

// hashFileFn is the reader the collector actually calls.
//
// **差し替えられるようにしてあるのは、検査のためです。** 読めない
// ファイルの扱いがこの変更の中身ですが、テストは root で走るので
// chmod では読めなくなりません。実環境が必ず成功する条件では、
// 失敗の分岐は一度も通りません —— このキャンペーンで
// `readVmRSSFn` のときに同じことに当たりました。
//
// 既定が本物であることは `TestTheDefaultFIMHashReaderIsTheRealOne`
// が留めます。**差し替え口を作って既定を留めないと、製品が常に
// 「読めた」を返す実装に置き換わっても検査は緑のままです。**
var hashFileFn = hashFile

// hashFile reads a file and returns its SHA-256 hex digest.
// Errors (including permission errors) are returned to the caller.
func hashFile(path string) (string, error) {
	// **読む前に記録する。** これを怠ると、自分のハッシュ計算が Linux の
	// IN_ACCESS 監視に拾われ、エージェントが自分の読み取りを
	// 「機微ファイルの不審な読み取り」として報告します（selfread.go 参照）。
	defer MarkSelfRead(path)()
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// isExcluded reports whether path matches any of the provided glob patterns.
// Pattern matching uses filepath.Match (shell glob syntax).
func isExcluded(path string, patterns []string) bool {
	for _, pattern := range patterns {
		matched, err := filepath.Match(pattern, path)
		if err == nil && matched {
			return true
		}
		// Also try matching on just the base name.
		matched, err = filepath.Match(pattern, filepath.Base(path))
		if err == nil && matched {
			return true
		}
		// Try a prefix/suffix match for directory patterns.
		if strings.HasPrefix(path, pattern) {
			return true
		}
	}
	return false
}
