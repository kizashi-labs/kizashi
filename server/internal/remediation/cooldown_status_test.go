package remediation

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/isolation"
)

// 同じ端末で同時に鳴った警報は、冷却の中で 1 回しか実行しない（台帳 P5-48）。
//
// 2026-12-03 の検証 EC2 で、深刻度 9 の Sigma 2 本（同じコマンドに当たる Execution と
// via Bash）が数十ミリ秒差で届き、rem-001 が 2 回動いた（2 回とも再現）。冷却の
// 「確かめる」と「刻む」が別の鍵で、刻むのは実行の後だったので、2 本とも確かめを
// 通っていた。AlertPipeline は TriggerOnAlert を並行に呼ぶ。
func TestSimultaneousAlertsOnOneHostRunTheRuleOnce(t *testing.T) {
	e, cmd := rem001Engine(t, isolation.Config{UnattendedEnabled: true})
	// 実行を遅くして、確かめと刻みの隙間を広げる（以前の実装ならほぼ必ず 2 回以上通る）。
	e.SetIsolator(slowIsolator{inner: isolation.New(cmd, nil, isolation.Config{UnattendedEnabled: true}), d: 50 * time.Millisecond})

	const n = 8
	var wg sync.WaitGroup
	var mu sync.Mutex
	executed := 0
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			logs := e.TriggerOnAlert(context.Background(), "alert", "agent-rhel", "ip-10-0-0-11", 9, nil)
			mu.Lock()
			executed += len(logs)
			mu.Unlock()
		}(i)
	}
	close(start)
	wg.Wait()

	if executed != 1 {
		t.Errorf("同じ端末に同時に %d 本鳴って、rem-001 が %d 回実行されました（冷却があるので 1 回のはず）", n, executed)
	}
	if cmd.count() != 1 {
		t.Errorf("隔離コマンドが %d 回送られました（1 回のはず）: %v", cmd.count(), cmd.isolated)
	}
}

// 別の端末は互いの冷却に巻き込まれない（以前からの性質。予約に変えても保つこと）。
func TestSimultaneousAlertsOnDifferentHostsEachRun(t *testing.T) {
	e, _ := rem001Engine(t, isolation.Config{UnattendedEnabled: true, Exempt: verifyExempt()})
	var wg sync.WaitGroup
	var mu sync.Mutex
	executed := 0
	for agent, host := range verifyHosts {
		wg.Add(1)
		go func(agent, host string) {
			defer wg.Done()
			logs := e.TriggerOnAlert(context.Background(), "alert-"+agent, agent, host, 9, nil)
			mu.Lock()
			executed += len(logs)
			mu.Unlock()
		}(agent, host)
	}
	wg.Wait()
	if executed != len(verifyHosts) {
		t.Errorf("端末 %d 台に 1 本ずつ鳴って、実行は %d 回でした（台数分のはず）", len(verifyHosts), executed)
	}
}

// 安全弁で止まった実行は "failed" ではなく "suppressed" と記録する（台帳 P5-48）。
// 除外・ドライラン・スイッチのどれでも同じ。後段の notify（requires: isolate_network）は
// 見送りになるが、それは壊れたのではない。
func TestSuppressedIsolationIsNotRecordedAsFailure(t *testing.T) {
	cases := []struct {
		name string
		cfg  isolation.Config
	}{
		{"exempt", isolation.Config{UnattendedEnabled: true, Exempt: verifyExempt()}},
		{"dry_run", isolation.Config{UnattendedEnabled: true, DryRun: true}},
		{"disabled", isolation.Config{UnattendedEnabled: false}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, cmd := rem001Engine(t, c.cfg)
			agent := "agent-rhel"
			if c.name == "exempt" {
				agent = "agent-ec2"
			}
			logs := e.TriggerOnAlert(context.Background(), "alert", agent, verifyHosts[agent], 9, nil)
			if len(logs) != 1 {
				t.Fatalf("実行は 1 回のはず: %d", len(logs))
			}
			if logs[0].Status != "suppressed" {
				t.Errorf("status = %q, want suppressed（actions: %+v）", logs[0].Status, logs[0].Actions)
			}
			res := isolateResult(t, logs)
			if !res.Suppressed {
				t.Errorf("isolate_network に Suppressed が立っていません: %+v", res)
			}
			if cmd.count() != 0 {
				t.Errorf("抑止なのに隔離が送られました: %v", cmd.isolated)
			}
		})
	}
}

// 本当に送れなかった（Gatekeeper が無い）ときは、今までどおり "failed"。
// suppressed に寄せすぎて、壊れた経路まで静かにならないこと。
func TestABrokenIsolationPathIsStillAFailure(t *testing.T) {
	e := NewEngine(nil, nil) // isolator 無し
	for _, r := range BuiltinRules() {
		if r.ID == "rem-001-critical-isolate" {
			e.addInMemory(r)
		}
	}
	logs := e.TriggerOnAlert(context.Background(), "alert", "agent-rhel", "ip-10-0-0-11", 9, nil)
	if len(logs) != 1 {
		t.Fatalf("実行は 1 回のはず: %d", len(logs))
	}
	if logs[0].Status != "failed" {
		t.Errorf("Gatekeeper が無いのに status = %q（failed のはず）: %+v", logs[0].Status, logs[0].Actions)
	}
}

// executionStatus の境界。
func TestExecutionStatus(t *testing.T) {
	sup := ActionResult{Suppressed: true}
	skip := ActionResult{Skipped: true}
	fail := ActionResult{}
	ok := ActionResult{Success: true}
	cases := []struct {
		name    string
		actions []ActionResult
		want    string
	}{
		{"all ok", []ActionResult{ok, ok}, "success"},
		{"some ok", []ActionResult{ok, fail}, "partial"},
		{"suppressed then skipped", []ActionResult{sup, skip}, "suppressed"},
		{"suppressed and a real failure", []ActionResult{sup, fail}, "failed"},
		{"only skipped", []ActionResult{skip}, "failed"},
		{"real failure", []ActionResult{fail}, "failed"},
	}
	for _, c := range cases {
		succ := 0
		for _, a := range c.actions {
			if a.Success {
				succ++
			}
		}
		if got := executionStatus(c.actions, succ, len(c.actions)); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// slowIsolator は Gatekeeper の前で少し待つ（冷却の隙間を広げるため）。
type slowIsolator struct {
	inner *isolation.Gatekeeper
	d     time.Duration
}

func (s slowIsolator) Isolate(ctx context.Context, r isolation.Request) (isolation.Result, error) {
	time.Sleep(s.d)
	return s.inner.Isolate(ctx, r)
}

func (s slowIsolator) Unisolate(ctx context.Context, r isolation.Request) (isolation.Result, error) {
	return s.inner.Unisolate(ctx, r)
}
