package collector

import (
	"path/filepath"
	"sync"
	"time"
)

// エージェント自身が読んだファイルの記録。
//
// **エージェントは自分の読み取りを自分で検知していました。**
//
// Linux のファイルコレクタは、機微ファイル (/etc/shadow 等) の**読み取り**を
// 拾うために IN_ACCESS 監視を張ります。FIM が同じファイルを既定 60 秒ごとに
// ハッシュするので、その読み取りがそのまま「機微ファイルの読み取り」として
// 報告されていました。
//
// 実測 (2026-09-28、検証環境の RHEL 端末): `/etc/shadow` の file イベントが
// 12 時間で 750 件（約 60 秒おき）。すべて pid 0・プロセス名空・操作は
// 当時 UNSPECIFIED で、sev8 の「Suspicious Read of /etc/shadow」が 2 日で
// 183 件鳴っていました。**FIM を有効にしていない端末では 0 件**で、
// 差は FIM の有無だけでした。
//
// inotify は読んだプロセスを教えないので、受け取った側では自分の読み取りかを
// 判別できません。**読む側が記録する**しかありません。
//
// **記録は「読んでいる間」と「読み終えてから selfReadGrace」だけ有効です。**
// 以前は読み始めから 5 秒間、そのパスの読み取りをすべて自分のものとして
// 捨てていました。FIM は 60 秒おきなので、時間の約 8% は**他者の読み取りも
// 黙って消える窓**が開いていました。読み終えた時刻から数えることで、窓を
// 実際に読んでいた時間＋配送の遅れ分に縮めます。
//
// 残る取りこぼし: 自分が読んでいる最中と直後 selfReadGrace 以内に他者が
// 同じファイルを読むと、その読み取りは区別できず捨てられます（inotify は
// 未読の同一イベントを 1 つにまとめるので、回数でも区別できません）。
var (
	selfReadMu sync.Mutex
	selfReads  = map[string]*selfReadState{}
)

type selfReadState struct {
	inflight int       // 読んでいる最中の数（同じファイルを並行して読むことがある）
	lastEnd  time.Time // 最後に読み終えた時刻
}

// selfReadGrace は、読み終えてから「自分が読んだ」とみなす猶予。inotify の
// 配送とコレクタの処理の遅れを吸収する分だけあればよい。長くすると、
// 他者の読み取りという本物の信号まで飲み込む。
const selfReadGrace = 2 * time.Second

// MarkSelfRead records that the agent itself is about to read path and returns
// a function to call when the read is finished (defer it). Call it BEFORE
// opening the file: the inotify event can be delivered before the read returns.
func MarkSelfRead(path string) (done func()) {
	if path == "" {
		return func() {}
	}
	p := filepath.Clean(path)
	selfReadMu.Lock()
	s := selfReads[p]
	if s == nil {
		s = &selfReadState{}
		selfReads[p] = s
	}
	s.inflight++
	selfReadMu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			selfReadMu.Lock()
			s.inflight--
			s.lastEnd = time.Now()
			selfReadMu.Unlock()
		})
	}
}

// WasSelfRead reports whether the agent is reading path now, or finished
// reading it within selfReadGrace. Expired records are dropped here, so the
// map does not grow while the agent runs.
func WasSelfRead(path string) bool {
	if path == "" {
		return false
	}
	p := filepath.Clean(path)
	selfReadMu.Lock()
	defer selfReadMu.Unlock()
	s := selfReads[p]
	if s == nil {
		return false
	}
	if s.inflight > 0 {
		return true
	}
	if time.Since(s.lastEnd) <= selfReadGrace {
		return true
	}
	delete(selfReads, p)
	return false
}
