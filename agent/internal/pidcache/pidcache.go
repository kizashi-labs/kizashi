// Package pidcache remembers, for a short while, which image a PID belonged to
// and when that process started.
//
// ★**なぜ要るのか。** Windows の `create_remote_thread` は、スレッドが作られた
// 瞬間に対象 PID から実体のパスを引こうとする（`OpenProcess` +
// `QueryFullProcessImageName`）。ところが**実測 (2026-11-17、検証 Windows 2 台)
// では 829 件のうち 321 件（39%）で空だった。** 届いた 4 割は、この種別の規則
// 13 本がどれも `TargetImage` を見るので、**どの規則でも判定されない。**
//
// 空になるのは、対象が「たったいま作られた（まだ初期化中の）」か「もう終わって
// いる」プロセスだから。実測では 922 件すべてが対象プロセスの起動から 5 秒以内
// （±1 秒が 548 件）で、5 秒を超えるものは 1 件も無かった。
//
// 一方、agent 自身は ProcessStart をすでに観測していて、同じ実体を知っている
// —— サーバ側で `process` イベントと突き合わせると**空の 91.1%（317/348）が
// 引けた。** つまり足りないのは情報ではなく、**手元での引き当て**である。
//
// PID は再利用される（台帳: Windows の親 PID 取り違え）。だから
//   - ProcessStart が来たら上書きする（その PID の持ち主が変わった）
//   - ProcessEnd が来たら消す（古い実体を後から返さない）
//
// の 2 つを守る。どちらも「古い名前を自信を持って返す」ことを防ぐためで、
// 引けないときは空を返す（推測しない）。
package pidcache

import (
	"sync"
	"time"
)

// DefaultCapacity は既定の上限。超えたら最も古い開始時刻のものから捨てる。
const DefaultCapacity = 8192

// DefaultMaxAge より古い記録は、上限に達したときの掃除で落とす。
const DefaultMaxAge = time.Hour

// ForgetGrace は、終了を告げられてからも記録を引ける猶予。
//
// ★**なぜ 0 ではないのか。** 対象の実体が引けなかったとき、スレッドの収集器は
// 一度だけ置いてから引き直す（2 つの ETW セッションのあいだに順序の保証が無い
// ため）。終了で即座に消すと、**1 秒ほどで終わるプロセスが引き直しに間に合わ
// ない。** 一方で猶予を長く取ると、PID が再利用されたときに前の持ち主の名前を
// 返しうる —— 再利用側の ProcessStart が来れば上書きされるので、危ないのは
// 「再利用され、かつその ProcessStart を取りこぼした」場合だけ。その窓を
// 数秒に限る。
// 引き直しの待ちの**合計**より長く取る。待ちは remoteThreadRetryDelay（3 秒）で、
// 記録が前の世代のままなら待ち直すので合わせて最大 9 秒（thread_etw.go の
// maxStaleWaits）。猶予がそれより短いと、待っている間に前の世代が消え、
// genLocked が新しい持ち主へ落ちて、その最初のスレッドの印を前の持ち主の
// スレッドが奪う（PR #2232 のレビュー。5 秒のままだった）。
// windows パッケージの TestForgetGraceOutlastsTheLongestWait が大小を見張る。
const ForgetGrace = 12 * time.Second

type entry struct {
	image string
	// started は対象プロセスの開始時刻。**分からないときはゼロ値**にする
	// （「分からない」を「いま始まった」と書かないため。齢を名乗るかどうかは
	// これで決まる）。
	started time.Time
	// seen はこの記録を入れた時刻。並べ替えと掃除に使う（started がゼロでも
	// 順番が決まるように、started とは別に持つ）。
	seen time.Time
	// exited が非ゼロなら終了を告げられている。ForgetGrace を過ぎたら引けない。
	// **壁時計**（c.now）で、猶予の計算にだけ使う。
	exited time.Time
	// exitedAt は終了の**イベントの時刻**（ETW のタイムスタンプ）。スレッドの時刻と
	// 比べる（ExitedBefore）のはこちら。分からなければゼロで、そのときだけ exited に落ちる。
	exitedAt time.Time
	// parent は親の PID（ProcessStart の ParentId）。0 は「分からない」。
	// 走査で拾う経路では分からないので 0 のまま。
	parent uint32
	// initialSeen は、親が作った最初のスレッドをもう数えたか。2 本目からは
	// 「子の最初のスレッド」ではない（ClaimInitialThread を参照）。
	initialSeen bool
}

// Cache は PID → 実体のパス・開始時刻の対応を覚える。並行に触って安全。
type Cache struct {
	mu sync.Mutex
	m  map[uint32]entry
	// hist は、同じ PID の新しい持ち主に上書きされた**前の世代**（新しい順）。
	// 終了から ForgetGrace の間だけ残す（genLocked の注記。台帳 P1-22）。
	hist     map[uint32][]entry
	capacity int
	maxAge   time.Duration
	now      func() time.Time
}

// New は上限つきのキャッシュを作る。capacity が 0 以下なら既定値。
func New(capacity int) *Cache {
	if capacity <= 0 {
		capacity = DefaultCapacity
	}
	return &Cache{
		m:        make(map[uint32]entry, capacity/4+1),
		hist:     make(map[uint32][]entry),
		capacity: capacity,
		maxAge:   DefaultMaxAge,
		now:      time.Now,
	}
}

// Default はプロセス全体で共有する 1 つ。収集器どちらからも触る。
var Default = New(DefaultCapacity)

// Remember は PID の実体と開始時刻を覚える。image が空なら覚えない
// （空を覚えると「引けた（中身は空）」と「引けない」の区別が消える）。
// 同じ PID の記録は上書きする —— PID が再利用されたとき、持ち主は新しい方。
//
// started がゼロ値なら「開始時刻は分からない」として覚える。**いまの時刻で
// 埋めない** —— 走査で見つけただけのプロセスを「たったいま始まった」と書くと、
// 齢が作り話になる。
func (c *Cache) Remember(pid uint32, image string, started time.Time) {
	if pid == 0 || image == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	// 前の世代は残さない（supersedeLocked は RememberStart だけが呼ぶ）。走査の
	// 経路は開始時刻を持たないので、世代の境目を言えない。
	if _, exists := c.m[pid]; !exists && len(c.m) >= c.capacity {
		c.evictLocked()
	}
	c.m[pid] = entry{image: image, started: started, seen: c.now()}
}

// RememberStart は Remember に親の PID を添える。ProcessStart を観測した経路
// （kernel ETW）から呼ぶ。親が分かると、子の最初のスレッドを注入と区別できる
// （ClaimInitialThread）。
//
// ★**同じ起動を 2 回覚えてよい**（同じ PID・同じ開始時刻・同じ親）。プロセスの
// 収集器は、ProcessStart を受けた直後にカーネルの名前で 1 回、補完のあとに
// 実体のパスで 1 回呼ぶ。2 回目は名前だけを書き換え、**最初のスレッドを数えた
// 印は残す** —— 消すと、親が作った 2 本目（一時停止で作ってから足す注入）が
// 「最初」と認められて捨てられる。
func (c *Cache) RememberStart(pid uint32, image string, started time.Time, parent uint32) {
	// ★**名前が空でも覚える（台帳 P1-22、2026-12-04）。** Remember と違い、ここで
	// 要るのは名前より**親と開始時刻**（子の最初のスレッドを見分ける材料）。
	// ProcessStart の ImageFileName が空の起動を覚えずにいたら、その子の最初の
	// スレッドは 1 つ前の世代（終わったプロセス）で判定されて送られていた。
	// 名前は補完の後に RefineImage が埋める。空の名前は呼び手がみな「引けない」と
	// 同じに扱う（Resolve の呼び手は img != "" を見る）。
	if pid == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	prev, exists := c.m[pid]
	if !exists && len(c.m) >= c.capacity {
		c.evictLocked()
	}
	e := entry{image: image, started: started, seen: c.now(), parent: parent}
	if exists && prev.exited.IsZero() && prev.parent == parent && prev.started.Equal(started) && !started.IsZero() {
		e.initialSeen = prev.initialSeen
	} else if exists {
		c.supersedeLocked(pid, prev, e)
	}
	c.m[pid] = e
}

// maxGenerations は 1 つの PID について残す前の世代の数。
const maxGenerations = 8

// supersedeLocked は、上書きされる記録 prev を前の世代として残す。同じ起動の
// 覚え直し（開始時刻と親が同じ）は世代ではないので残さない。呼ぶ側が mu を持つこと。
//
// prev に終了の印が無ければ、いまの時刻で付ける —— PID は持ち主が終わるまで
// 使い回されないので、新しい持ち主が来たなら前の持ち主は終わっている
// （終了を取りこぼした場合でも、ForgetGrace を過ぎれば消える）。
func (c *Cache) supersedeLocked(pid uint32, prev, next entry) {
	if prev.parent == next.parent && prev.started.Equal(next.started) {
		return
	}
	now := c.now()
	if prev.exited.IsZero() {
		prev.exited = now
		// 終了を取りこぼしていても、新しい持ち主の開始より前に終わっている。
		// 比べる時計（ETW の時刻）でその上限を持つ。
		prev.exitedAt = next.started
	}
	h := append([]entry{prev}, c.hist[pid]...)
	kept := h[:0]
	for _, g := range h {
		if now.Sub(g.exited) <= ForgetGrace && len(kept) < maxGenerations {
			kept = append(kept, g)
		}
	}
	if len(kept) == 0 {
		delete(c.hist, pid)
		return
	}
	c.hist[pid] = kept
}

// generationSkew は、スレッドの時刻と ProcessStart の時刻を比べるときの許し。
// 2 つは別の ETW セッション（manifest の Kernel-Process と kernel logger）だが、
// どちらも同じ時計の ETW のタイムスタンプなので、許しは丸めの分だけ取る。
// プロセスが起動して・終わって・その PID が次に使われるまでには、これより
// ずっと長くかかる（cmd /c exit でも数十 ms）。
const generationSkew = time.Millisecond

// genLocked は「at の時点でこの PID の持ち主だった世代」を返す。gen は -1 なら
// いまの記録、0 以上なら c.hist[pid] の添字。呼ぶ側が mu を持つこと。
//
// ★**なぜ要るのか（台帳 P1-22、2026-12-04 実測）。** スレッドの判定は、対象の
// ProcessStart が届くのを最大 3 秒待つ。子が立て続けに立ち上がると、その 3 秒の
// 間に対象が終わり、**同じ PID が次の子に使い回されて記録が上書きされる**。
// 以前はいまの記録（＝新しい持ち主）で判定していたので、前の持ち主の最初の
// スレッドが「新しい持ち主の最初のスレッド」として数えられ、新しい持ち主の
// 本当の最初のスレッドが「2 本目」として送られていた。ENDPOINT-01 で 12 秒に 480 本の
// 再現をしたら 140 件が送られ、相手の PID は**すべて**窓の中で 2〜7 回使い
// 回されていた（1 回しか使われなかった PID からの漏れは 0 件）。
//
// 選び方: いまの記録がスレッドより後に始まっていれば（＝スレッドの相手では
// ありえない）、前の世代を新しい順に見て、スレッド以前に始まった最初のものを
// 使う。見つからなければいまの記録を返す（以前と同じ扱い）。
func (c *Cache) genLocked(pid uint32, at time.Time) (entry, int, bool) {
	e, ok := c.m[pid]
	if !ok {
		return entry{}, -1, false
	}
	if at.IsZero() || e.started.IsZero() || !e.started.After(at.Add(generationSkew)) {
		return e, -1, true
	}
	now := c.now()
	for i, g := range c.hist[pid] {
		if now.Sub(g.exited) > ForgetGrace {
			break // 新しい順なので、以降はもっと古い
		}
		if !g.started.IsZero() && !g.started.After(at.Add(generationSkew)) {
			return g, i, true
		}
	}
	return e, -1, true
}

// RefineImage は、同じ起動（同じ PID・開始時刻・親）の記録の**名前だけ**を書き換える。
// それ以外（終了の印・最初のスレッドを数えた印）には触らない。
//
// ★**補完の後で覚え直すときは RememberStart ではなくこれを使う（台帳 P1-22、案 A）。**
// プロセスの収集器は補完（ハッシュ・4688 待ち）を ETW の callback の外で後から行う
// ので、補完が終わる頃にはそのプロセスがもう終わっていることがある。RememberStart で
// 覚え直すと記録を作り直し、**終了の印が消えて、終わったプロセスが生き返る**
// （その PID の次の持ち主のスレッドが前の世代として判定されなくなる）。
// 記録が別の起動に替わっていれば（PID の使い回し）何もしない。
func (c *Cache) RefineImage(pid uint32, started time.Time, parent uint32, image string) {
	if pid == 0 || image == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[pid]
	if ok && e.parent == parent && e.started.Equal(started) {
		e.image = image
		c.m[pid] = e
		return
	}
	// 補完が終わる前に PID が使い回されていれば、その起動は前の世代にある
	// （genLocked）。前の世代の名前も実体のパスにしておく。
	for i, g := range c.hist[pid] {
		if g.parent == parent && g.started.Equal(started) {
			c.hist[pid][i].image = image
			return
		}
	}
}

// InitialThread は ClaimInitialThread の答え。
type InitialThread int

const (
	// NotInitial は、子の最初のスレッドではない（注入の候補として扱う）。
	// 対象を知らない（＝agent より前から動いている、または引けない）ときもこれ。
	NotInitial InitialThread = iota
	// Initial は、親が子を作った直後の最初のスレッド。注入ではない。
	Initial
	// Unknown は、対象は知っているが親か開始時刻が分からない（走査で拾った経路）。
	// 呼ぶ側が別の手がかりで決める。
	Unknown
)

// ClaimInitialThread は「creator が target に作ったスレッド」が、親が子を作った
// 直後の最初のスレッドかを答える。最初のスレッドだと答えたら、その子については
// 印を付け、**2 本目からは NotInitial を返す**。
//
// ★**なぜ要るのか（台帳 P1-22、2026-11-19 実測）。** Kernel-Process の ThreadStart
// は、子プロセスの最初のスレッドも「作った側（親）≠ 走る側（子）」として出す。
// 以前はこれを減らすために「作った側が C:\Windows\ の下なら捨てる」としていたが、
// それでは powershell・rundll32・explorer・winlogon からの**本物の注入も全部捨てる**。
// 検証端末で、起動から 70 秒たった powershell に別の powershell から
// CreateRemoteThread でスレッドを作ったら、イベントは 1 件も届かなかった。
// 注入を見張る規則 10 本のうち少なくとも 5 本は、注入元が C:\Windows\ の下の
// 実体なので、どんな注入でも鳴りえなかった。
//
// 判定は 3 つが揃ったときだけ Initial:
//
//	creator が target の親である（ProcessStart の ParentId）
//	target の開始から window 以内である
//	その子について、まだ最初のスレッドを数えていない
//
// ★**3 つ目が要る。** 子を一時停止で作ってからスレッドを足す注入
// （early bird など）は、親が・起動直後に・2 本目を作る形になる。
func (c *Cache) ClaimInitialThread(creator, target uint32, at time.Time, window time.Duration) InitialThread {
	c.mu.Lock()
	defer c.mu.Unlock()
	// ★at の時点の持ち主で判定する（genLocked の注記）。
	e, gen, ok := c.genLocked(target, at)
	if !ok {
		return NotInitial
	}
	if !e.exited.IsZero() && c.now().Sub(e.exited) > ForgetGrace {
		return NotInitial
	}
	if e.parent == 0 || e.started.IsZero() || at.IsZero() {
		return Unknown
	}
	if e.parent != creator || e.initialSeen {
		return NotInitial
	}
	if d := at.Sub(e.started); d < -window || d > window {
		return NotInitial
	}
	if gen < 0 {
		e.initialSeen = true
		c.m[target] = e
	} else {
		c.hist[target][gen].initialSeen = true
	}
	return Initial
}

// Forget はその PID に終了の印を付ける。ProcessEnd で呼ぶ —— 印を付けないと、
// PID が再利用された後に**前の持ち主の名前を返す**。印から ForgetGrace を過ぎた
// 記録は引けなくなる（遅れて引き直す経路のための猶予）。
func (c *Cache) Forget(pid uint32) {
	c.ForgetAt(pid, time.Time{})
}

// ForgetAt は Forget に終了のイベントの時刻（ETW のタイムスタンプ）を添える。
//
// ★**なぜ要るのか（台帳 P1-22、2026-12-05 実測）。** ExitedBefore は「終了がスレッドより
// 前か」を比べる。スレッドの時刻は ETW のタイムスタンプなのに、終了は壁時計
// （Forget を処理した時刻）で記録していた。ETW の時刻はセッションを始めたときの
// 基準で QPC から換算されるので、Windows の時刻同期で壁時計が調整されると、
// **agent が長く動くほど 2 つの時計がずれる。** ETW の側が進むと、短命な子
// （Go のビルドの compile.exe）の最初のスレッドが「その子の終了より後」に見え、
// 持ち主そのものを前の世代と取り違えて送っていた。ENDPOINT-01 で同じ空キャッシュの
// Go のビルド（子 476 本）を回すと、15 時間動いた 1.4.55 は 106 件を送り、
// 同じ本体を再起動した直後は 0 件だった。
//
// 同じ時計どうしで比べるために、終了も ETW の時刻で持つ。猶予（ForgetGrace）は
// 記録を残す長さの話なので、壁時計のまま。
func (c *Cache) ForgetAt(pid uint32, at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[pid]
	if !ok {
		return
	}
	e.exited = c.now()
	e.exitedAt = at
	c.m[pid] = e
}

// exitTime は「終了がスレッドより前か」を比べるための終了の時刻。イベントの時刻が
// あればそれ、無ければ（走査の経路）壁時計に落ちる。
func (e entry) exitTime() time.Time {
	if !e.exitedAt.IsZero() {
		return e.exitedAt
	}
	return e.exited
}

// ExitedBefore は、記録が「at より前に終わったと告げられたプロセス」のものかを答える。
//
// ★**終わったプロセスの中にスレッドは作れない。** だから at のスレッドがこの PID に
// 作られたなら、それは**同じ PID の新しい持ち主**で、記録は前の世代である
// （台帳 P1-22、2026-11-23 に Go のビルドで実測: 子が数百立ち上がって PID が
// すぐ使い回され、前の世代の記録に当たって「親の 2 本目」と判定されていた）。
//
// exited は Forget を処理した時刻（プロセスの収集器の遅れを含む）なので、本当の
// 終了はそれ以前。exited が at より前なら、本当の終了も at より前 —— この向きの
// 判定は遅れがあっても誤らない（逆向きは遅れで外れうるので使わない）。
func (c *Cache) ExitedBefore(pid uint32, at time.Time) bool {
	if at.IsZero() {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, _, ok := c.genLocked(pid, at)
	// ★壁時計の exited ではなくイベントの時刻で比べる（ForgetAt の注記）。
	return ok && !e.exited.IsZero() && e.exitTime().Before(at)
}

// Lookup は覚えている実体と開始時刻を返す。知らなければ ok=false。
func (c *Cache) Lookup(pid uint32) (image string, started time.Time, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[pid]
	if !ok {
		return "", time.Time{}, false
	}
	if !e.exited.IsZero() && c.now().Sub(e.exited) > ForgetGrace {
		delete(c.m, pid)
		delete(c.hist, pid) // 前の世代はこれより前に終わっている
		return "", time.Time{}, false
	}
	return e.image, e.started, true
}

// Len は覚えている件数。
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m)
}

// Resolve は「いま引けた値」を優先し、空のときだけ記録に落ちる。
//
//	direct      その場で引けた実体（引けなければ空）
//	image       採用した実体（どちらも無ければ空）
//	age         対象プロセスの齢（記録があるときだけ。無ければ 0 と knownAge=false）
//	fromCache   記録から埋めたか
//
// ★**direct を優先するのは、記録のほうが古くなりうるから。** PID が再利用されて
// いれば、いま引けた値が正しい。
func (c *Cache) Resolve(direct string, pid uint32, at time.Time) (image string, age time.Duration, knownAge, fromCache bool) {
	// ★いまの記録より前の世代が at の持ち主なら、その名前と齢を返す（genLocked）。
	// direct はいま OS から引いた名前＝新しい持ち主のものなので使わない。
	c.mu.Lock()
	if g, gen, ok := c.genLocked(pid, at); ok && gen >= 0 {
		c.mu.Unlock()
		return g.image, at.Sub(g.started), true, true
	}
	c.mu.Unlock()
	cached, started, ok := c.Lookup(pid)
	if ok && !started.IsZero() && !at.IsZero() {
		if started.After(at) {
			// ★**記録の持ち主は、このイベントより後に始まっている。** PID が
			// 再利用されたか、時計がずれている。どちらにしても、いま引ける名前
			// （direct も記録も）は**別の世代のもの**なので、名前を返さない。
			//
			// これが要るのは、引けなかったイベントを数秒置いて引き直すから。
			// その猶予のあいだに対象が終わって PID が再利用されると、新しい
			// 持ち主の ProcessStart が記録を上書きする。齢だけ伏せて名前を返すと、
			// **無関係な実行体に注入を結びつけた報告**になる。
			return "", 0, false, false
		}
		age, knownAge = at.Sub(started), true
	}
	if direct != "" {
		return direct, age, knownAge, false
	}
	if ok {
		return cached, age, knownAge, true
	}
	return "", age, knownAge, false
}

// evictLocked は最も古い開始時刻のものを 1 件落とす。ついでに古すぎる記録も
// まとめて落とす（長く走り続ける端末で、終了イベントを取りこぼした分が
// 溜まるのを防ぐ）。呼ぶ側が mu を持っていること。
func (c *Cache) evictLocked() {
	now := c.now()
	cutoff := now.Add(-c.maxAge)
	for pid, e := range c.m {
		if e.seen.Before(cutoff) || (!e.exited.IsZero() && now.Sub(e.exited) > ForgetGrace) {
			delete(c.m, pid)
			delete(c.hist, pid)
		}
	}
	if len(c.m) < c.capacity {
		return
	}
	var oldestPID uint32
	var oldest time.Time
	first := true
	for pid, e := range c.m {
		if first || e.seen.Before(oldest) {
			oldestPID, oldest, first = pid, e.seen, false
		}
	}
	if !first {
		delete(c.m, oldestPID)
		delete(c.hist, oldestPID)
	}
}

// GenerationAt は判定の実績を数えるための読み取り（台帳 P1-22、2026-12-04）。
// at の時点の世代（genLocked）があるか、その親が creator か、そして at より後に
// 始まった世代（いまの記録か前の世代）のうち最も早いものとの差を返す。
//
// 送ったスレッドがどの形かを分けるために使う:
//
//	後に始まった世代が at のすぐ後  子の最初のスレッドの時刻が ProcessStart より
//	                                 早く、1 つ前の世代を選んだ（generationSkew 不足）
//	世代が無い・後の世代も無い       ProcessStart を受け取れていない
func (c *Cache) GenerationAt(pid, creator uint32, at time.Time) (found, parentMatch bool, nextAfter time.Duration, hasNext bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	g, _, ok := c.genLocked(pid, at)
	if ok {
		found = true
		parentMatch = g.parent != 0 && g.parent == creator
	}
	consider := func(e entry) {
		if e.started.IsZero() || !e.started.After(at) {
			return
		}
		if d := e.started.Sub(at); !hasNext || d < nextAfter {
			nextAfter, hasNext = d, true
		}
	}
	if e, ok := c.m[pid]; ok {
		consider(e)
	}
	for _, e := range c.hist[pid] {
		consider(e)
	}
	return found, parentMatch, nextAfter, hasNext
}
