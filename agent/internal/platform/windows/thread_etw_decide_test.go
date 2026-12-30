//go:build windows

package windows

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	v1 "github.com/edr-platform/proto/agent/v1"

	"github.com/edr-platform/agent/internal/collector"
	"github.com/edr-platform/agent/internal/pidcache"
	etw "github.com/edr-platform/agent/internal/platform/windows/etw"
)

type rtSender struct {
	mu   sync.Mutex
	n    int
	ages []int64  // 送った各件の target_process_age_ms（無ければ -1）
	imgs []string // 送った各件の target_image
	srcs []string // 送った各件の source_image
}

func (s *rtSender) SendEvents(_ context.Context, b *v1.EventBatch) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n++
	age := int64(-1)
	for _, e := range b.GetEvents() {
		// Id は "create_remote_thread:<id>:<JSON>"。JSON は最初の '{' から。
		if i := strings.Index(e.GetId(), "{"); i >= 0 {
			var p struct {
				Age *int64 `json:"target_process_age_ms"`
				Img string `json:"target_image"`
				Src string `json:"source_image"`
			}
			if json.Unmarshal([]byte(e.GetId()[i:]), &p) == nil {
				if p.Age != nil {
					age = *p.Age
				}
				s.imgs = append(s.imgs, p.Img)
				s.srcs = append(s.srcs, p.Src)
			}
		}
	}
	s.ages = append(s.ages, age)
	return nil
}

func (s *rtSender) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.n
}

// 判定の表（台帳 P1-22）。2026-11-19 の実測では、注入元が C:\Windows\ の下だと
// 起動 70 秒の相手への注入も捨てていた。その形を含めて並べる。
//
// PID は実在しない大きな値にして、pidToName（OS に問い合わせる）が空を返し、
// 実体は pidcache から引かれるようにしてある。
func TestDecideRemoteThread(t *testing.T) {
	const ps = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	const ssm = `C:\Program Files\Amazon\SSM\ssm-document-worker.exe`
	now := time.Date(2026, 11, 19, 6, 44, 24, 0, time.UTC)

	cases := []struct {
		name        string
		source      string
		parent      uint32 // 対象の親（0 = 分からない）
		startedAgo  time.Duration
		knownTarget bool
		second      bool // 同じ親子でもう 1 本目を数えた後か
		want        bool // 送るか
	}{
		{"powershell から起動 70 秒の相手へ（試験の形）", ps, 1, 70 * time.Second, true, false, true},
		{"agent より前から動いている相手へ（lsass など）", ps, 0, 0, false, false, true},
		{"親が子を作った直後の最初のスレッド（SSM）", ssm, 77, time.Second, true, false, false},
		{"親が直後に足した 2 本目（一時停止で作ってから注入）", ssm, 77, time.Second, true, true, true},
		{"System の下の別の実体が、開始直後の子に作った（昇格の appinfo）", ps, 1, time.Second, true, false, false},
		{"System の外の別の実体が、開始直後の子に作った", ssm, 1, time.Second, true, false, true},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := uint32(4_000_000 + 10*i)
			tgt := src + 1
			parent := tc.parent
			if parent == 77 {
				parent = src // 作った側が親
			}
			if tc.knownTarget {
				pidcache.Default.RememberStart(tgt, `C:\target.exe`, now.Add(-tc.startedAgo), parent)
			}
			if tc.second {
				pidcache.Default.ClaimInitialThread(src, tgt, now.Add(-tc.startedAgo+100*time.Millisecond), initialThreadWindow)
			}
			s := &rtSender{}
			c := &ETWRemoteThreadCollector{agentID: "t", sender: s}
			c.decideRemoteThread(src, tc.source, tgt, now)
			if got := s.count() == 1; got != tc.want {
				t.Errorf("送った=%v、期待=%v", got, tc.want)
			}
		})
	}
}

// 遅らせた最初のスレッドと、その間に届いた 2 本目の順序（PR #2010 のレビュー）。
//
// 子の ProcessStart より先に最初のスレッドが届いて遅らされ、待っているあいだに
// ProcessStart と親の注入（2 本目）が届く。2 本目をその場で判定すると、2 本目が
// 「最初」と認められて捨てられ、遅れた本物の最初のスレッドが送られてしまう。
// 送られるべきは 2 本目（齢 2 秒）である。
func TestDeferredInitialThreadKeepsOrder(t *testing.T) {
	const ssm = `C:\Program Files\Amazon\SSM\ssm-document-worker.exe`
	src := uint32(4_100_000)
	tgt := src + 1
	started := time.Date(2026, 11, 19, 8, 0, 0, 0, time.UTC)
	first := started.Add(100 * time.Millisecond)
	inject := started.Add(2 * time.Second)

	s := &rtSender{}
	c := &ETWRemoteThreadCollector{agentID: "t", sender: s}
	c.routeRemoteThread(src, ssm, tgt, first, 50*time.Millisecond) // 対象を知らない → 遅らせる
	pidcache.Default.RememberStart(tgt, `C:\target.exe`, started, src)
	c.routeRemoteThread(src, ssm, tgt, inject, 50*time.Millisecond) // 列の後ろに並ぶべき

	deadline := time.Now().Add(5 * time.Second)
	for {
		c.deferMu.Lock()
		_, pending := c.deferred[tgt]
		c.deferMu.Unlock()
		if !pending {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("遅延判定が終わらない")
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.ages) != 1 || s.ages[0] != 2000 {
		t.Fatalf("送ったものの齢 = %v、期待 = [2000]（2 本目の注入だけ）", s.ages)
	}
}

// 補完の前に覚えた basename だけの対象への注入は、パスが分かるまで待つ
// （PR #2028 のレビュー）。その場で送ると target_image が "notepad.exe" になり、
// `endswith: '\notepad.exe'` の規則に当たらない。
func TestBasenameOnlyTargetWaitsForThePath(t *testing.T) {
	const injector = `C:\Users\u\AppData\Local\Temp\x.exe`
	const full = `C:\Windows\System32\notepad.exe`
	parent := uint32(4_200_000)
	tgt := parent + 1
	other := parent + 2
	started := time.Date(2026, 11, 20, 4, 0, 0, 0, time.UTC)

	pidcache.Default.RememberStart(tgt, `notepad.exe`, started, parent)
	s := &rtSender{}
	c := &ETWRemoteThreadCollector{agentID: "t", sender: s}
	c.routeRemoteThread(other, injector, tgt, started.Add(200*time.Millisecond), 50*time.Millisecond)
	pidcache.Default.RememberStart(tgt, full, started, parent) // 補完が終わった

	deadline := time.Now().Add(5 * time.Second)
	for s.count() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("注入が送られない")
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.imgs) != 1 || s.imgs[0] != full {
		t.Fatalf("送った target_image = %q、期待 = [%q]", s.imgs, full)
	}
}

// 判定の出口はどれも数える（台帳 P1-22、2026-11-20）。注入 5 回中 1 回が届かず、
// agent のどこで消えたのかを言える数字が無かった。
// cross_process は、どこかの出口で必ず数え直される。
func TestRemoteThreadStatsAccountForEveryExit(t *testing.T) {
	const ps = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	const user = `C:\Users\u\AppData\Local\Temp\x.exe`
	parent := uint32(4_300_000)
	child := parent + 1
	victim := parent + 2
	started := time.Date(2026, 11, 20, 7, 0, 0, 0, time.UTC)
	pidcache.Default.RememberStart(child, ps, started, parent)
	pidcache.Default.RememberStart(victim, ps, started.Add(-time.Minute), 1)

	exits := func() uint64 {
		return rtDropInitial.Load() + rtDropUnknownSystemRoot.Load() +
			rtDropYoungSystemRoot.Load() + rtEmitted.Load() + rtBuildFailed.Load() +
			rtSendFailed.Load() + rtDeferredLost.Load()
	}
	before := exits()
	initial0, emitted0 := rtDropInitial.Load(), rtEmitted.Load()

	s := &rtSender{}
	c := &ETWRemoteThreadCollector{agentID: "t", sender: s}
	c.routeRemoteThread(parent, ps, child, started.Add(10*time.Millisecond), time.Millisecond) // 子の最初のスレッド
	c.routeRemoteThread(parent+9, user, victim, started.Add(time.Second), time.Millisecond)    // 注入

	if got := rtDropInitial.Load() - initial0; got != 1 {
		t.Errorf("drop_initial の増分 = %d、期待 1", got)
	}
	if got := rtEmitted.Load() - emitted0; got != 1 {
		t.Errorf("emitted の増分 = %d、期待 1", got)
	}
	if got := exits() - before; got != 2 {
		t.Errorf("出口の合計の増分 = %d、期待 2（判定した 2 件）", got)
	}
	args := remoteThreadStatsArgs()
	keys := map[string]bool{}
	for i := 0; i+1 < len(args); i += 2 {
		keys[args[i].(string)] = true
	}
	for _, k := range []string{"cross_process", "source_from_cache", "source_unknown", "drop_initial", "emitted", "send_failed", "deferred_lost"} {
		if !keys[k] {
			t.Errorf("実績行に %q が無い", k)
		}
	}
}

type panicSender struct{}

func (panicSender) SendEvents(context.Context, *v1.EventBatch) error { panic("boom") }

// 待ちの判定が panic で落ちたら、判定中の 1 件も失った数に入れる
// （PR #2037 のレビュー）。列が 1 件だけのとき、以前の数え方では 0 と出た。
func TestDeferredPanicCountsTheInFlightEvent(t *testing.T) {
	const user = `C:\Users\u\AppData\Local\Temp\x.exe`
	tgt := uint32(4_400_000)
	lost0 := rtDeferredLost.Load()

	c := &ETWRemoteThreadCollector{agentID: "t", sender: panicSender{}}
	c.routeRemoteThread(tgt+1, user, tgt, time.Now(), 10*time.Millisecond) // 知らない対象 → 待つ

	deadline := time.Now().Add(5 * time.Second)
	for rtDeferredLost.Load() == lost0 {
		if time.Now().After(deadline) {
			t.Fatal("deferred_lost が増えない（判定中の 1 件を数えていない）")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := rtDeferredLost.Load() - lost0; got != 1 {
		t.Errorf("deferred_lost の増分 = %d、期待 1", got)
	}
}

// 作った側の名前が引けない注入も送る（台帳 P1-22、2026-11-20）。
// 以前は入口で return していたので、注入して即座に終わる道具は届かなかった。
// PID は実在しない大きな値にして、pidToName（OS に問い合わせる）が空を返すようにする。
func TestThreadFromUnresolvableSourceIsStillJudged(t *testing.T) {
	const victimImg = `C:\Windows\System32\notepad.exe`
	src := uint32(4_500_000)
	victim := src + 1
	gone := src + 2
	gonePath := `C:\Users\u\AppData\Local\Temp\inject.exe`
	started := time.Now().Add(-time.Minute)
	pidcache.Default.RememberStart(victim, victimImg, started, 1)
	pidcache.Default.RememberStart(gone, gonePath, started.Add(-time.Second), 1) // 記録はあるが OS からは引けない

	thread := func(source, target uint32) *etw.Event {
		return &etw.Event{
			System: etw.EventSystem{
				EventID:     etwThreadStartID,
				Execution:   etw.EventExecution{ProcessID: source},
				TimeCreated: etw.EventTimeCreated{SystemTime: time.Now()},
			},
			EventData: map[string]string{"ProcessID": fmt.Sprint(target)},
		}
	}
	s := &rtSender{}
	c := &ETWRemoteThreadCollector{agentID: "t", sender: s}
	unknown0, cache0 := rtSourceUnknown.Load(), rtSourceFromCache.Load()

	c.handleETWEvent(thread(src, victim))  // 作った側はどこにも記録が無い
	c.handleETWEvent(thread(gone, victim)) // 作った側は記録から引ける

	if got := s.count(); got != 2 {
		t.Fatalf("送った件数 = %d、期待 2（作った側の名前が引けなくても注入は送る）", got)
	}
	if got := rtSourceUnknown.Load() - unknown0; got != 1 {
		t.Errorf("source_unknown の増分 = %d、期待 1", got)
	}
	if got := rtSourceFromCache.Load() - cache0; got != 1 {
		t.Errorf("source_from_cache の増分 = %d、期待 1", got)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.srcs) != 2 || s.srcs[0] != "" || s.srcs[1] != gonePath {
		t.Errorf("送った source_image = %q、期待 [\"\" %q]", s.srcs, gonePath)
	}
}

// PID が再利用されたあとの記録は、作った側の名前に使わない（PR #2051 のレビュー）。
// 記録の開始時刻がスレッドの時刻より後なら、それは別の世代である。
func TestReusedSourcePIDIsNotAttributedToTheNewOwner(t *testing.T) {
	const victimImg = `C:\Windows\System32\notepad.exe`
	const newOwner = `C:\Windows\System32\svchost.exe`
	src := uint32(4_600_000)
	victim := src + 1
	at := time.Now().Add(-2 * time.Second)
	pidcache.Default.RememberStart(victim, victimImg, at.Add(-time.Minute), 1)
	pidcache.Default.RememberStart(src, newOwner, at.Add(time.Second), 1) // スレッドより後に始まった持ち主

	s := &rtSender{}
	c := &ETWRemoteThreadCollector{agentID: "t", sender: s}
	unknown0 := rtSourceUnknown.Load()
	c.handleETWEvent(&etw.Event{
		System: etw.EventSystem{
			EventID:     etwThreadStartID,
			Execution:   etw.EventExecution{ProcessID: src},
			TimeCreated: etw.EventTimeCreated{SystemTime: at},
		},
		EventData: map[string]string{"ProcessID": fmt.Sprint(victim)},
	})
	if got := rtSourceUnknown.Load() - unknown0; got != 1 {
		t.Errorf("source_unknown の増分 = %d、期待 1（新しい世代の名前を使った）", got)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.srcs) != 1 || s.srcs[0] != "" {
		t.Errorf("送った source_image = %q、期待 [\"\"]（新しい持ち主 %q を使わない）", s.srcs, newOwner)
	}
}

// System（PID 4）へのスレッドは送らない（台帳 P1-22、2026-11-22）。agent が起動する
// たびに自分の ETW セッションの数だけ `edr-agent.exe → PID 4` が出ていた。
func TestThreadIntoSystemProcessIsNotSent(t *testing.T) {
	s := &rtSender{}
	c := &ETWRemoteThreadCollector{agentID: "t", sender: s}
	same0, cross0 := rtSameProcess.Load(), rtCrossProcess.Load()
	c.handleETWEvent(&etw.Event{
		System: etw.EventSystem{
			EventID:     etwThreadStartID,
			Execution:   etw.EventExecution{ProcessID: 4_700_000},
			TimeCreated: etw.EventTimeCreated{SystemTime: time.Now()},
		},
		EventData: map[string]string{"ProcessID": "4"},
	})
	if got := s.count(); got != 0 {
		t.Errorf("System へのスレッドを %d 件送った（期待 0）", got)
	}
	if rtSameProcess.Load()-same0 != 1 || rtCrossProcess.Load() != cross0 {
		t.Errorf("same_process に数えていない（same +%d, cross +%d）",
			rtSameProcess.Load()-same0, rtCrossProcess.Load()-cross0)
	}
}

// PID が使い回されたとき、前の世代の記録で判定しない（台帳 P1-22、2026-11-23）。
// Go のビルドで子が数百立ち上がり、同じ PID の終わった前の世代（最初のスレッドは
// 数え済み）に当たって「親の 2 本目」として送られていた。待つあいだに新しい持ち主の
// ProcessStart が届けば、それは子の最初のスレッドとして捨てる。
func TestStaleTargetGenerationWaitsForTheNewOwner(t *testing.T) {
	const goExe = `C:\Program Files\Go\bin\go.exe`
	parent := uint32(4_800_000)
	child := parent + 1
	old := time.Now().Add(-30 * time.Second)
	pidcache.Default.RememberStart(child, `C:\go\compile.exe`, old, parent)
	pidcache.Default.ClaimInitialThread(parent, child, old.Add(time.Millisecond), initialThreadWindow) // 前の世代の最初のスレッド
	pidcache.Default.Forget(child)
	time.Sleep(2 * time.Millisecond)
	at := time.Now() // 前の世代が終わった後に作られたスレッド

	s := &rtSender{}
	c := &ETWRemoteThreadCollector{agentID: "t", sender: s}
	initial0 := rtDropInitial.Load()
	c.routeRemoteThread(parent, goExe, child, at, 50*time.Millisecond)
	pidcache.Default.RememberStart(child, `C:\go\asm.exe`, at, parent) // 新しい持ち主が届く

	deadline := time.Now().Add(5 * time.Second)
	for rtDropInitial.Load() == initial0 && s.count() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("判定が終わらない")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := s.count(); got != 0 {
		t.Errorf("新しい持ち主の最初のスレッドを %d 件送った（前の世代の記録で 2 本目と判定した）", got)
	}
	if got := rtDropInitial.Load() - initial0; got != 1 {
		t.Errorf("drop_initial の増分 = %d、期待 1", got)
	}
}

// 待っても新しい持ち主が届かなければ、前の世代の名前・齢を付けて送らない。
func TestStaleTargetWithoutNewOwnerIsNotNamedAfterTheOldOne(t *testing.T) {
	const tool = `C:\Users\u\AppData\Local\Temp\x.exe`
	parent := uint32(4_900_000)
	child := parent + 1
	old := time.Now().Add(-30 * time.Second)
	pidcache.Default.RememberStart(child, `C:\go\compile.exe`, old, parent)
	pidcache.Default.Forget(child)
	time.Sleep(2 * time.Millisecond)

	s := &rtSender{}
	c := &ETWRemoteThreadCollector{agentID: "t", sender: s}
	stale0 := rtStaleTarget.Load()
	c.routeRemoteThread(parent, tool, child, time.Now(), 20*time.Millisecond)

	deadline := time.Now().Add(5 * time.Second)
	for s.count() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("送られない")
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.imgs[0] != "" || s.ages[0] != -1 {
		t.Errorf("前の世代の名前・齢を付けた: target_image=%q age=%d", s.imgs[0], s.ages[0])
	}
	if got := rtStaleTarget.Load() - stale0; got != 1 {
		t.Errorf("stale_target の増分 = %d、期待 1", got)
	}
}

// 子が立て続けに立ち上がっても、待ちの上限に当たらない（台帳 P1-22、2026-12-02）。
// 12 秒に 480 本（conhost 込みで約 80 本/秒）×待ち 3 秒で同時に 200 を超え、
// 上限 128 に当たった分が待たずに判定されて注入として送られていた。
func TestBurstOfUnknownTargetsAllWait(t *testing.T) {
	const n = 300
	base := uint32(4_960_000)
	capped0, deferred0 := rtDeferCapped.Load(), rtDeferred.Load()
	s := &rtSender{}
	c := &ETWRemoteThreadCollector{agentID: "t", sender: s}
	for i := uint32(0); i < n; i++ {
		c.routeRemoteThread(base, `C:\Windows\System32\cmd.exe`, base+1+i, time.Now(), 200*time.Millisecond)
	}
	if got := rtDeferCapped.Load() - capped0; got != 0 {
		t.Errorf("%d 件が待ちの上限に当たって待たずに判定された（%d 本の同時の待ち）", got, n)
	}
	if got := rtDeferred.Load() - deferred0; got != n {
		t.Errorf("待ちに回った件数 = %d、期待 %d", got, n)
	}
	deadline := time.Now().Add(10 * time.Second)
	for remoteThreadRetries.Load() > 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
}

// 子が立て続けに立ち上がり、待つあいだに同じ PID が次の子に使い回されても、
// 子の最初のスレッドを送らない（台帳 P1-22、2026-12-04）。ENDPOINT-01 で 12 秒に
// 480 本の再現をしたら、上限を 4096 に広げた後も 140 件が送られ、相手の PID は
// すべて窓の中で 2〜7 回使い回されていた。
func TestBurstWithPIDReuseDoesNotLeakInitialThreads(t *testing.T) {
	const pids, gens = 40, 4
	parent := uint32(5_100_000)
	base := parent + 1
	s := &rtSender{}
	c := &ETWRemoteThreadCollector{agentID: "t", sender: s}
	initial0 := rtDropInitial.Load()
	t0 := time.Now().Add(-time.Second) // 終了の印（Forget の時刻）より前に収める
	for g := 0; g < gens; g++ {
		for i := uint32(0); i < pids; i++ {
			pid := base + i
			start := t0.Add(time.Duration(g*50)*time.Millisecond + time.Duration(i)*time.Microsecond)
			// 子の最初のスレッドは ProcessStart より先に届くことが多い（だから待つ）。
			c.routeRemoteThread(parent, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, pid, start.Add(100*time.Microsecond), 100*time.Millisecond)
			pidcache.Default.RememberStart(pid, `cmd.exe`, start, parent)
			pidcache.Default.Forget(pid)
		}
	}
	want := uint64(pids * gens)
	deadline := time.Now().Add(10 * time.Second)
	for rtDropInitial.Load()-initial0+uint64(s.count()) < want {
		if time.Now().After(deadline) {
			t.Fatalf("判定が終わらない: drop_initial +%d, 送った %d", rtDropInitial.Load()-initial0, s.count())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := s.count(); got != 0 {
		t.Errorf("子の最初のスレッドを %d 件送った（%d 本中）。使い回された PID の新しい世代で判定している", got, want)
	}
	if got := rtDropInitial.Load() - initial0; got != want {
		t.Errorf("drop_initial の増分 = %d、期待 %d", got, want)
	}
}

// 新しい持ち主の ProcessStart が最初の待ちより遅れて届いても、子の最初のスレッドを
// 送らない（台帳 P1-22、2026-12-04）。記録が前の世代のまま（スレッドより前に
// 終わったプロセス）なら、送らずにもう一度待つ。
func TestStaleTargetWaitsAgainForALateProcessStart(t *testing.T) {
	parent := uint32(5_200_000)
	child := parent + 1
	old := time.Now().Add(-30 * time.Second)
	pidcache.Default.RememberStart(child, `C:\Windows\System32\conhost.exe`, old, 3092)
	pidcache.Default.Forget(child)
	time.Sleep(2 * time.Millisecond)
	at := time.Now()

	s := &rtSender{}
	c := &ETWRemoteThreadCollector{agentID: "t", sender: s}
	initial0, redefer0 := rtDropInitial.Load(), rtRedeferStale.Load()
	const delay = 50 * time.Millisecond
	c.routeRemoteThread(parent, "", child, at, delay)
	time.Sleep(delay + delay/2) // 最初の待ちが明けた後に届く
	pidcache.Default.RememberStart(child, `C:\Windows\System32\conhost.exe`, at, parent)

	deadline := time.Now().Add(5 * time.Second)
	for rtDropInitial.Load() == initial0 && s.count() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("判定が終わらない")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := s.count(); got != 0 {
		t.Errorf("遅れて届いた持ち主の最初のスレッドを %d 件送った", got)
	}
	if rtRedeferStale.Load() == redefer0 {
		t.Error("redefer_stale が増えていない（待ち直していない）")
	}
}

// 同じ相手の列に並んだ件も、待ちに入った時刻から合わせて
// delay × (1 + maxStaleWaits) を超えて待たない（PR #2232 のレビュー）。
// 回数で数えると、同時に届いた 3 件が 9・15・21 秒（delay=3s）で判定されていた。
func TestStaleWaitsAreBoundedPerThreadNotPerQueue(t *testing.T) {
	parent := uint32(5_300_000)
	child := parent + 1
	pidcache.Default.RememberStart(child, `C:\Windows\System32\conhost.exe`, time.Now().Add(-30*time.Second), 3092)
	pidcache.Default.Forget(child)
	time.Sleep(2 * time.Millisecond)
	at := time.Now()

	s := &rtSender{}
	c := &ETWRemoteThreadCollector{agentID: "t", sender: s}
	const delay = 100 * time.Millisecond
	start := time.Now()
	for i := 0; i < 3; i++ {
		c.routeRemoteThread(parent, "", child, at.Add(time.Duration(i)*time.Microsecond), delay)
	}
	deadline := time.Now().Add(5 * time.Second)
	for s.count() < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("判定が終わらない（送った %d 件）", s.count())
		}
		time.Sleep(5 * time.Millisecond)
	}
	bound := delay * (1 + maxStaleWaits)
	if got := time.Since(start); got > bound+delay {
		t.Errorf("3 件を判定し終えるまで %v（上限 %v）。列の後ろの件が待ちをやり直している", got, bound)
	}
}

// 前の世代を残す猶予は、スレッドの待ちの合計より長いこと（PR #2232 のレビュー）。
// 短いと、待ち直している間に前の世代が消え、新しい持ち主の最初のスレッドの印を
// 前の持ち主のスレッドが奪う。片方だけ変えるとここで赤になる。
func TestForgetGraceOutlastsTheLongestWait(t *testing.T) {
	longest := remoteThreadRetryDelay * (1 + maxStaleWaits)
	if pidcache.ForgetGrace <= longest {
		t.Errorf("pidcache.ForgetGrace = %v、待ちの合計 = %v。猶予が待ちより短い", pidcache.ForgetGrace, longest)
	}
}

// ETW の時計が壁時計より進んでいても、短命な子の最初のスレッドを送らない
// （台帳 P1-22、2026-12-05）。終了の印を壁時計で付けていたので、15 時間動いた
// agent は Go のビルドの compile.exe を「スレッドより前に終わった」と読み、
// 476 本の子に対して 106 件を送った。再起動した直後（ずれ無し）は 0 件だった。
func TestShortLivedChildIsInitialEvenWhenTheETWClockRunsAhead(t *testing.T) {
	pc := &ETWProcessCollector{out: make(chan collector.ProcessEvent, 16)}
	q := newEnrichQueue()
	pc.enrichQ = q
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pc.startEnrichWorker(ctx, q)

	parent, child := uint32(5_500_000), uint32(5_500_001)
	etwNow := time.Now().Add(2 * time.Second) // ETW の時計は壁時計より 2 秒進んでいる
	pc.handleKernelProcessEvent(kernelProcEvent(kpOpcodeStart, child, parent, `compile.exe`, etwNow))
	pc.handleKernelProcessEvent(kernelProcEvent(kpOpcodeEnd, child, 0, ``, etwNow.Add(100*time.Millisecond)))

	s := &rtSender{}
	c := &ETWRemoteThreadCollector{agentID: "t", sender: s}
	initial0 := rtDropInitial.Load()
	c.routeRemoteThread(parent, `C:\Program Files\Go\bin\go.exe`, child, etwNow.Add(time.Millisecond), 20*time.Millisecond)

	deadline := time.Now().Add(5 * time.Second)
	for rtDropInitial.Load() == initial0 && s.count() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("判定が終わらない")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := s.count(); got != 0 {
		t.Errorf("短命な子の最初のスレッドを %d 件送った（終了を壁時計で比べている）", got)
	}
}
