package pidcache

import (
	"sync"
	"testing"
	"time"
)

func TestRememberAndLookup(t *testing.T) {
	c := New(16)
	start := time.Date(2026, 11, 17, 2, 0, 0, 0, time.UTC)
	c.Remember(1234, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, start)

	img, got, ok := c.Lookup(1234)
	if !ok {
		t.Fatal("覚えたはずの PID が引けません")
	}
	if img != `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` {
		t.Errorf("実体が違います: %q", img)
	}
	if !got.Equal(start) {
		t.Errorf("開始時刻が違います: %v", got)
	}
	if _, _, ok := c.Lookup(9999); ok {
		t.Error("知らない PID が引けてしまいます")
	}
}

// 空の実体は覚えない —— 覚えると「引けた（空）」と「引けない」の区別が消える。
func TestEmptyImageIsNotRemembered(t *testing.T) {
	c := New(16)
	c.Remember(10, "", time.Now())
	if c.Len() != 0 {
		t.Errorf("空の実体を覚えています（件数 %d）", c.Len())
	}
	c.Remember(0, `C:\x.exe`, time.Now())
	if c.Len() != 0 {
		t.Errorf("PID 0 を覚えています（件数 %d）", c.Len())
	}
}

// ★PID は再利用される（台帳: Windows の親 PID 取り違え）。終了で消し、開始で
// 上書きしないと、**後から前の持ち主の名前を自信を持って返す。**
func TestPIDReuseDoesNotReturnTheOldOwner(t *testing.T) {
	c := New(16)
	t0 := time.Date(2026, 11, 17, 2, 0, 0, 0, time.UTC)
	now := t0
	c.now = func() time.Time { return now }

	c.Remember(500, `C:\Temp\old.exe`, t0)
	c.Forget(500)
	// 猶予のあいだは引ける（遅れて引き直す経路のため）。
	if _, _, ok := c.Lookup(500); !ok {
		t.Fatal("終了直後に引けません。引き直しが間に合わなくなります")
	}
	// 猶予を過ぎたら引けない。
	now = t0.Add(ForgetGrace + time.Second)
	if _, _, ok := c.Lookup(500); ok {
		t.Fatal("猶予を過ぎても引けています。前の持ち主の名前を返します")
	}
	if c.Len() != 0 {
		t.Errorf("引けなくなった記録が残っています（%d 件）", c.Len())
	}

	now = t0
	c.Remember(500, `C:\Temp\old.exe`, t0)
	c.Remember(500, `C:\Windows\System32\notepad.exe`, t0.Add(time.Minute))
	img, started, ok := c.Lookup(500)
	if !ok {
		t.Fatal("上書き後に引けません")
	}
	if img != `C:\Windows\System32\notepad.exe` {
		t.Errorf("古い持ち主を返しています: %q", img)
	}
	if !started.Equal(t0.Add(time.Minute)) {
		t.Errorf("開始時刻が上書きされていません: %v", started)
	}
}

// Resolve は「いま引けた値」を優先する（記録のほうが古くなりうる）。
func TestResolvePrefersTheDirectValue(t *testing.T) {
	c := New(16)
	t0 := time.Date(2026, 11, 17, 2, 0, 0, 0, time.UTC)
	c.Remember(77, `C:\Temp\stale.exe`, t0)

	img, age, knownAge, fromCache := c.Resolve(`C:\Windows\explorer.exe`, 77, t0.Add(3*time.Second))
	if img != `C:\Windows\explorer.exe` {
		t.Errorf("その場で引けた値を採用していません: %q", img)
	}
	if fromCache {
		t.Error("fromCache が true になっています")
	}
	if !knownAge || age != 3*time.Second {
		t.Errorf("齢が合いません: %v (known=%v)", age, knownAge)
	}
}

// 空のときだけ記録に落ちる —— これが 39% の穴を埋める経路。
func TestResolveFallsBackToTheCache(t *testing.T) {
	c := New(16)
	t0 := time.Date(2026, 11, 17, 2, 0, 0, 0, time.UTC)
	c.Remember(88, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, t0)

	img, age, knownAge, fromCache := c.Resolve("", 88, t0.Add(400*time.Millisecond))
	if img != `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` {
		t.Errorf("記録から埋められていません: %q", img)
	}
	if !fromCache {
		t.Error("fromCache が false です")
	}
	if !knownAge || age != 400*time.Millisecond {
		t.Errorf("齢が合いません: %v (known=%v)", age, knownAge)
	}

	// 記録も無ければ空のまま。**推測しない。**
	img, _, knownAge, fromCache = c.Resolve("", 99, t0)
	if img != "" || fromCache || knownAge {
		t.Errorf("知らない PID で何かを返しています: img=%q fromCache=%v knownAge=%v", img, fromCache, knownAge)
	}
}

// ★**記録の持ち主がイベントより後に始まっていたら、名前も返さない。**
// PID が再利用されたか、時計がずれている。どちらにしても、いま引ける名前は
// 別の世代のもので、返すと**無関係な実行体に注入を結びつけた報告**になる。
//
// これが要るのは、引けなかったイベントを 1.2 秒置いて引き直すから。その猶予の
// あいだに対象が終わって PID が再利用されると、新しい持ち主の ProcessStart が
// 記録を上書きする。
func TestResolveRejectsANewerPIDGeneration(t *testing.T) {
	c := New(16)
	t0 := time.Date(2026, 11, 17, 2, 0, 0, 0, time.UTC)
	c.Remember(5, `C:\Windows\System32\notepad.exe`, t0)

	img, age, knownAge, fromCache := c.Resolve("", 5, t0.Add(-time.Second))
	if img != "" || knownAge || age != 0 || fromCache {
		t.Errorf("別の世代の名前を返しています: img=%q age=%v known=%v fromCache=%v",
			img, age, knownAge, fromCache)
	}

	// その場で引けた値も同じ（再利用後の）世代のものなので、やはり返さない。
	if img, _, _, _ := c.Resolve(`C:\Windows\System32\notepad.exe`, 5, t0.Add(-time.Second)); img != "" {
		t.Errorf("その場で引けた値を別の世代として退けていません: %q", img)
	}

	// 同時刻（齢 0）は退けない —— 起動と同時のスレッドは正当な観測。
	if img, _, known, _ := c.Resolve("", 5, t0); img == "" || !known {
		t.Errorf("起動と同時のスレッドを退けています: img=%q known=%v", img, known)
	}
}

func TestCapacityIsBounded(t *testing.T) {
	const cap = 32
	c := New(cap)
	base := time.Date(2026, 11, 17, 2, 0, 0, 0, time.UTC)
	for i := 1; i <= cap*3; i++ {
		c.Remember(uint32(i), `C:\x.exe`, base.Add(time.Duration(i)*time.Second))
	}
	if c.Len() > cap {
		t.Errorf("上限 %d を超えています: %d 件", cap, c.Len())
	}
	// 新しいものは残っていること（捨てるのは古い方から）。
	if _, _, ok := c.Lookup(uint32(cap * 3)); !ok {
		t.Error("いちばん新しい記録が捨てられています")
	}
}

// 上限に達したときの掃除で、古すぎる記録がまとめて落ちる。
func TestStaleEntriesArePruned(t *testing.T) {
	c := New(4)
	t0 := time.Date(2026, 11, 17, 2, 0, 0, 0, time.UTC)
	now := t0.Add(-2 * DefaultMaxAge)
	c.now = func() time.Time { return now }
	// 古い時点で 4 件入れる（掃除は「記録を入れた時刻」で測る）。
	for i := uint32(1); i <= 4; i++ {
		c.Remember(i, `C:\old.exe`, now)
	}
	now = t0
	c.Remember(100, `C:\new.exe`, now)
	if _, _, ok := c.Lookup(1); ok {
		t.Error("古すぎる記録が残っています")
	}
	if _, _, ok := c.Lookup(100); !ok {
		t.Error("新しい記録が入っていません")
	}
}

func TestConcurrentUse(t *testing.T) {
	c := New(256)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(base uint32) {
			defer wg.Done()
			for j := uint32(0); j < 200; j++ {
				pid := base*200 + j + 1
				c.Remember(pid, `C:\x.exe`, time.Now())
				c.Lookup(pid)
				c.Resolve("", pid, time.Now())
				if j%3 == 0 {
					c.Forget(pid)
				}
			}
		}(uint32(i))
	}
	wg.Wait()
	if c.Len() > 256 {
		t.Errorf("上限を超えています: %d", c.Len())
	}
}

// 走査で見つけただけのプロセス（開始時刻が分からない）では、齢を名乗らない。
// ★**「分からない」を「いま始まった」と書くと、ずっと走っているプロセスへの
// 注入が「起動と同時」に見える。**
func TestUnknownStartTimeDoesNotFabricateAge(t *testing.T) {
	c := New(16)
	now := time.Date(2026, 11, 17, 2, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }

	c.Remember(321, `C:\Windows\System32\svchost.exe`, time.Time{})

	img, started, ok := c.Lookup(321)
	if !ok || img != `C:\Windows\System32\svchost.exe` {
		t.Fatalf("実体が引けません: img=%q ok=%v", img, ok)
	}
	if !started.IsZero() {
		t.Errorf("分からない開始時刻が埋められています: %v", started)
	}
	resolved, age, knownAge, fromCache := c.Resolve("", 321, now.Add(time.Hour))
	if resolved != `C:\Windows\System32\svchost.exe` || !fromCache {
		t.Errorf("記録から埋められていません: %q (fromCache=%v)", resolved, fromCache)
	}
	if knownAge || age != 0 {
		t.Errorf("齢を名乗っています: %v (known=%v)", age, knownAge)
	}
}

// 親が子を作った直後の最初のスレッドだけを Initial と答え、2 本目・親以外・
// 時間外は注入の候補として返す（台帳 P1-22）。
func TestClaimInitialThread(t *testing.T) {
	start := time.Date(2026, 11, 19, 6, 43, 14, 0, time.UTC)
	const parent, child, other = 100, 200, 300
	w := 5 * time.Second

	c := New(16)
	c.RememberStart(child, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, start, parent)

	if got := c.ClaimInitialThread(other, child, start.Add(time.Second), w); got != NotInitial {
		t.Errorf("親以外が作ったスレッドを最初のスレッドと答えた: %v", got)
	}
	if got := c.ClaimInitialThread(parent, child, start.Add(time.Second), w); got != Initial {
		t.Fatalf("親が直後に作った最初のスレッドを Initial と答えない: %v", got)
	}
	// 2 本目（一時停止で作ってからスレッドを足す注入の形）は候補に戻す。
	if got := c.ClaimInitialThread(parent, child, start.Add(2*time.Second), w); got != NotInitial {
		t.Errorf("親の 2 本目を最初のスレッドと答えた: %v", got)
	}

	// 時間外: 起動から 70 秒後に親が作ったスレッドは注入の候補（実測した試験の形）。
	c.RememberStart(child+1, `C:\x.exe`, start, parent)
	if got := c.ClaimInitialThread(parent, child+1, start.Add(70*time.Second), w); got != NotInitial {
		t.Errorf("起動 70 秒後のスレッドを最初のスレッドと答えた: %v", got)
	}

	// 知らない対象（agent より前から動いている lsass など）は注入の候補。
	if got := c.ClaimInitialThread(parent, 999, start, w); got != NotInitial {
		t.Errorf("知らない対象を NotInitial と答えない: %v", got)
	}

	// 走査で拾った経路（親も開始時刻も分からない）は Unknown。
	c.Remember(400, `C:\y.exe`, time.Time{})
	if got := c.ClaimInitialThread(parent, 400, start, w); got != Unknown {
		t.Errorf("親の分からない対象を Unknown と答えない: %v", got)
	}
}

// プロセスの収集器は同じ起動を 2 回覚える（補完の前にカーネルの名前で、
// 補完のあとに実体のパスで）。2 回目で「最初のスレッドは数えた」が消えると、
// 親の 2 本目（一時停止で作ってから足す注入）が最初と認められて捨てられる。
func TestRememberStartTwiceKeepsTheInitialMark(t *testing.T) {
	start := time.Date(2026, 11, 20, 2, 43, 36, 0, time.UTC)
	const parent, child = 5224, 2828
	w := 5 * time.Second

	c := New(16)
	c.RememberStart(child, `powershell.exe`, start, parent)
	if got := c.ClaimInitialThread(parent, child, start.Add(100*time.Millisecond), w); got != Initial {
		t.Fatalf("補完前に覚えた子の最初のスレッドを Initial と答えない: %v", got)
	}
	c.RememberStart(child, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, start, parent)
	if got := c.ClaimInitialThread(parent, child, start.Add(time.Second), w); got != NotInitial {
		t.Errorf("2 回目に覚えたあと、親の 2 本目を最初のスレッドと答えた: %v", got)
	}
	if img, _, _ := c.Lookup(child); img != `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` {
		t.Errorf("2 回目で名前が実体のパスに書き換わらない: %q", img)
	}

	// 別の起動（PID の再利用。開始時刻が違う）なら印は引き継がない。
	c.RememberStart(child, `C:\other.exe`, start.Add(10*time.Second), parent)
	if got := c.ClaimInitialThread(parent, child, start.Add(10*time.Second+50*time.Millisecond), w); got != Initial {
		t.Errorf("PID を再利用した新しい子の最初のスレッドを Initial と答えない: %v", got)
	}
}

// 終わったプロセスの記録は、終了より後のスレッドに対して「前の世代」と答える。
func TestExitedBefore(t *testing.T) {
	now := time.Date(2026, 11, 23, 13, 0, 0, 0, time.UTC)
	c := New(16)
	c.now = func() time.Time { return now }
	c.RememberStart(10, `C:\go\compile.exe`, now.Add(-30*time.Second), 1)
	if c.ExitedBefore(10, now.Add(time.Second)) {
		t.Fatal("終わっていない記録を前の世代と答えた")
	}
	c.Forget(10) // exited = now
	if !c.ExitedBefore(10, now.Add(time.Second)) {
		t.Error("終了より後のスレッドに対して前の世代と答えない")
	}
	if c.ExitedBefore(10, now.Add(-time.Second)) {
		t.Error("終了より前のスレッドに対して前の世代と答えた（遅れた終了の通知で誤る向き）")
	}
	if c.ExitedBefore(10, time.Time{}) || c.ExitedBefore(99, now.Add(time.Second)) {
		t.Error("時刻が無い・記録が無いのに前の世代と答えた")
	}
	// 新しい持ち主の ProcessStart で上書きされたら、前の世代ではない。
	c.RememberStart(10, `C:\go\asm.exe`, now.Add(2*time.Second), 1)
	if c.ExitedBefore(10, now.Add(3*time.Second)) {
		t.Error("上書きされた新しい持ち主を前の世代と答えた")
	}
}

// 補完の後の覚え直しは名前だけを書き換え、終了の印と「数え済み」の印を残す
// （台帳 P1-22、案 A）。別の起動に替わっていれば何もしない。
func TestRefineImageKeepsTheExitAndInitialMarks(t *testing.T) {
	now := time.Date(2026, 12, 1, 14, 47, 0, 0, time.UTC)
	c := New(16)
	c.now = func() time.Time { return now }
	started := now.Add(-time.Second)
	c.RememberStart(20, `cmd.exe`, started, 7)
	if got := c.ClaimInitialThread(7, 20, started.Add(time.Millisecond), 5*time.Second); got != Initial {
		t.Fatalf("前提が崩れた: %v", got)
	}
	c.Forget(20)

	c.RefineImage(20, started, 7, `C:\Windows\System32\cmd.exe`)
	if img, _, _ := c.Lookup(20); img != `C:\Windows\System32\cmd.exe` {
		t.Errorf("名前が書き換わらない: %q", img)
	}
	if !c.ExitedBefore(20, now.Add(time.Second)) {
		t.Error("覚え直しで終了の印が消えた（終わったプロセスが生き返った）")
	}
	if got := c.ClaimInitialThread(7, 20, started.Add(2*time.Millisecond), 5*time.Second); got != NotInitial {
		t.Errorf("覚え直しで「数え済み」の印が消えた: %v", got)
	}

	// 別の起動（PID の使い回し）には触らない。
	c.RememberStart(21, `a.exe`, started, 7)
	c.RefineImage(21, started.Add(time.Second), 7, `C:\other.exe`)
	if img, _, _ := c.Lookup(21); img != `a.exe` {
		t.Errorf("別の起動の名前を書き換えた: %q", img)
	}
}

// 待つあいだに PID が使い回されても、スレッドの時刻の持ち主で判定する
// （台帳 P1-22、2026-12-04）。ENDPOINT-01 で 12 秒に 480 本の子を立ち上げたら、
// 送った 140 件の相手の PID はすべて窓の中で 2〜7 回使い回されていた。
// 前の世代 X の最初のスレッドが新しい世代 Y の「最初」として数えられ、
// Y の本当の最初のスレッドが「2 本目」として送られていた。
func TestClaimInitialThreadUsesTheGenerationAtTheThreadTime(t *testing.T) {
	now := time.Date(2026, 12, 4, 4, 33, 40, 0, time.UTC)
	c := New(16)
	c.now = func() time.Time { return now }
	const parent, pid = 7, 30
	x := now.Add(-2 * time.Second)
	y := x.Add(40 * time.Millisecond)
	c.RememberStart(pid, `C:\Windows\System32\cmd.exe`, x, parent)
	c.Forget(pid)
	c.RememberStart(pid, `C:\Windows\System32\conhost.exe`, y, parent)

	// 判定は両方とも Y が来た後（＝待ちから戻ったとき）に行われる。
	if got := c.ClaimInitialThread(parent, pid, x.Add(time.Millisecond), 5*time.Second); got != Initial {
		t.Errorf("前の世代 X の最初のスレッド = %v、期待 Initial", got)
	}
	if got := c.ClaimInitialThread(parent, pid, y.Add(time.Millisecond), 5*time.Second); got != Initial {
		t.Errorf("新しい世代 Y の最初のスレッド = %v、期待 Initial（X のスレッドに数え済みにされた）", got)
	}
	// 2 本目はどちらの世代でも 2 本目。
	if got := c.ClaimInitialThread(parent, pid, x.Add(2*time.Millisecond), 5*time.Second); got != NotInitial {
		t.Errorf("X の 2 本目 = %v、期待 NotInitial", got)
	}
	if got := c.ClaimInitialThread(parent, pid, y.Add(2*time.Millisecond), 5*time.Second); got != NotInitial {
		t.Errorf("Y の 2 本目 = %v、期待 NotInitial", got)
	}

	// 名前と齢も X のもの（いま OS から引ける名前＝Y のものは使わない）。
	img, age, knownAge, fromCache := c.Resolve(`C:\Windows\System32\conhost.exe`, pid, x.Add(5*time.Millisecond))
	if img != `C:\Windows\System32\cmd.exe` || !knownAge || age != 5*time.Millisecond || !fromCache {
		t.Errorf("X の時刻で引いた = %q age=%v known=%v cache=%v", img, age, knownAge, fromCache)
	}
	// X は Y より前に終わっているが、X の時刻のスレッドにとって X は前の世代ではない。
	if c.ExitedBefore(pid, x.Add(time.Millisecond)) {
		t.Error("X の時刻のスレッドを「前の世代に当たった」と答えた")
	}
	// 補完の後の覚え直しは、上書きされた X にも届く。
	c.RefineImage(pid, x, parent, `C:\Windows\System32\cmd.exe.refined`)
	if img, _, _, _ := c.Resolve("", pid, x.Add(time.Millisecond)); img != `C:\Windows\System32\cmd.exe.refined` {
		t.Errorf("前の世代の名前が書き換わらない: %q", img)
	}
}

// 前の世代は ForgetGrace を過ぎたら使わない（いつまでも古い持ち主を返さない）。
func TestOldGenerationsExpire(t *testing.T) {
	now := time.Date(2026, 12, 4, 4, 33, 40, 0, time.UTC)
	c := New(16)
	c.now = func() time.Time { return now }
	x := now.Add(-time.Second)
	c.RememberStart(31, `x.exe`, x, 7)
	c.Forget(31)
	c.RememberStart(31, `y.exe`, x.Add(100*time.Millisecond), 7)
	now = now.Add(ForgetGrace + time.Second)
	if img, _, _, _ := c.Resolve("", 31, x.Add(time.Millisecond)); img == `x.exe` {
		t.Error("猶予を過ぎた前の世代の名前を返した")
	}
}

// ProcessStart の名前が空でも、親と開始時刻は覚える（台帳 P1-22、2026-12-04）。
// 12 秒に 480 本の再現で、世代の直しの後に残った送出 7 件は、どれも cmd が自分の
// conhost に作った最初のスレッドで、判定のときに conhost の記録が無かった
// （1 つ前の世代＝終わったプロセスで判定された）。名前が空の起動を覚えずにいた。
func TestRememberStartKeepsParentWithoutImage(t *testing.T) {
	now := time.Date(2026, 12, 4, 6, 43, 50, 0, time.UTC)
	c := New(16)
	c.now = func() time.Time { return now }
	const cmd, pid = 6580, 1948
	old := now.Add(-2 * time.Second)
	c.RememberStart(pid, `C:\Windows\System32\conhost.exe`, old, 3092) // 前の持ち主
	c.Forget(pid)
	started := now.Add(-time.Second)
	c.RememberStart(pid, "", started, cmd) // 名前の無い ProcessStart

	if got := c.ClaimInitialThread(cmd, pid, started.Add(time.Millisecond), 5*time.Second); got != Initial {
		t.Errorf("名前の無い起動の最初のスレッド = %v、期待 Initial", got)
	}
	if c.ExitedBefore(pid, started.Add(time.Millisecond)) {
		t.Error("名前の無い起動を前の世代（終わったプロセス）と取り違えた")
	}
	// 名前は補完の後に埋まる。
	c.RefineImage(pid, started, cmd, `C:\Windows\System32\conhost.exe`)
	if img, _, _ := c.Lookup(pid); img != `C:\Windows\System32\conhost.exe` {
		t.Errorf("補完の後の名前 = %q", img)
	}
}

// 待ち直している間（スレッドの側は最大 9 秒）に同じ PID が次の子に使われて
// 終わっても、前の世代は残っていて、前の持ち主のスレッドが次の子の最初の
// スレッドの印を奪わない（PR #2232 のレビューの再現。猶予 5 秒では 6 秒目に崩れた）。
// 9 秒は windows パッケージの remoteThreadRetryDelay × (1 + maxStaleWaits)。
func TestGenerationsOutliveTheLongestThreadWait(t *testing.T) {
	const longestWait = 9 * time.Second
	t0 := time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)
	now := t0
	c := New(16)
	c.now = func() time.Time { return now }
	const parent, pid = 7, 40
	c.RememberStart(pid, `cmd.exe`, t0.Add(-time.Millisecond), parent) // X
	now = t0.Add(10 * time.Millisecond)
	c.Forget(pid)
	now = t0.Add(time.Second)
	c.RememberStart(pid, `cmd.exe`, now, parent) // Y（同じ親の次の子）
	now = t0.Add(1100 * time.Millisecond)
	c.Forget(pid)
	now = t0.Add(2 * time.Second)
	c.RememberStart(pid, `conhost.exe`, now, 9) // Z

	now = t0.Add(longestWait) // 待ち直しが明けて判定する時刻
	if got := c.ClaimInitialThread(parent, pid, t0, 5*time.Second); got != Initial {
		t.Errorf("X の最初のスレッド = %v、期待 Initial", got)
	}
	if got := c.ClaimInitialThread(parent, pid, t0.Add(time.Second+time.Millisecond), 5*time.Second); got != Initial {
		t.Errorf("Y の最初のスレッド = %v、期待 Initial（X のスレッドに印を奪われた）", got)
	}
}

// 終了は ETW の時刻で比べる。壁時計で比べると、agent が長く動いて 2 つの時計が
// ずれたときに、持ち主そのものを「スレッドより前に終わった」と取り違える
// （台帳 P1-22、2026-12-05。15 時間動いた 1.4.55 が Go のビルドで 106 件を送った）。
func TestExitedBeforeComparesEventTimeNotWallClock(t *testing.T) {
	s := time.Date(2026, 12, 5, 2, 50, 0, 0, time.UTC) // ETW の時刻
	wall := s.Add(-2 * time.Second)                    // 壁時計は ETW より 2 秒遅れている
	c := New(16)
	c.now = func() time.Time { return wall }
	const parent, pid = 7, 50
	c.RememberStart(pid, `C:\go\pkg\tool\compile.exe`, s, parent)
	wall = wall.Add(100 * time.Millisecond)
	c.ForgetAt(pid, s.Add(100*time.Millisecond)) // 100ms で終わった

	if c.ExitedBefore(pid, s.Add(time.Millisecond)) {
		t.Error("持ち主の最初のスレッドを「終わった後」と判定した（壁時計で比べている）")
	}
	if !c.ExitedBefore(pid, s.Add(200*time.Millisecond)) {
		t.Error("終了より後のスレッドを「終わる前」と判定した")
	}
	if got := c.ClaimInitialThread(parent, pid, s.Add(time.Millisecond), 5*time.Second); got != Initial {
		t.Errorf("最初のスレッド = %v、期待 Initial", got)
	}
}
