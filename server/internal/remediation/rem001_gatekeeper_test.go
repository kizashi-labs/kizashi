package remediation

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/edr-platform/server/internal/isolation"
)

// rem-001（深刻度 9 以上で isolate_network）を、**本物の Gatekeeper** に繋いで流す。
//
// 検証 EC2 の remediation_exclusions には 2026-08-13 から `*`（全ホスト）が入っていて、
// 理由は「rem-001 が AUTO_ISOLATE_DRY_RUN を無視して隔離するため一時停止」。
// その不具合は、修復エンジンが NATS へ直接 publish していたことだった（engine.go の
// actionIsolateNetwork の注記）。いまは Gatekeeper を通る。
//
// ここで確かめるのは「`*` を外したときに、rem-001 が配備の安全弁を本当に通るか」で、
// 偽の isolator ではそれを言えない（偽物は安全弁を持たない）。だから
// isolation.New で組み、送出口（CommandSender）だけを数える。
//
// 経路の集約そのもの（Gatekeeper 以外が commands.<id>.isolate を組み立てていないか）は
// internal/isolation/chokepoint_test.go が見ている。

type countingCommander struct {
	mu       sync.Mutex
	isolated []string
}

func (c *countingCommander) IsolateEndpoint(_ context.Context, agentID, _, _, _, _ string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.isolated = append(c.isolated, agentID)
	return nil
}

func (c *countingCommander) UnisolateEndpoint(context.Context, string, string, string) error {
	return nil
}

func (c *countingCommander) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.isolated)
}

// 検証 EC2 の端末に似せた対応表。AUTO_ISOLATE_EXEMPT はホスト名で書かれているので、
// api と同じく agentID → ホスト名の解決手段を Gatekeeper に持たせる。
var verifyHosts = map[string]string{
	"agent-ec2":         "ip-10-0-0-10",
	"agent-endpoint-01": "ENDPOINT-01",
	"agent-endpoint-02": "ENDPOINT-02",
	"agent-rhel":        "ip-10-0-0-11",
}

func verifyExempt() []string { return []string{"ip-10-0-0-10", "ENDPOINT-01", "ENDPOINT-02"} }

func rem001Engine(t *testing.T, cfg isolation.Config) (*Engine, *countingCommander) {
	t.Helper()
	cmd := &countingCommander{}
	cfg.HostnameResolver = func(_ context.Context, agentID string) string { return verifyHosts[agentID] }
	gk := isolation.New(cmd, nil, cfg)
	e := NewEngine(nil, nil)
	e.SetIsolator(gk)
	// 組み込みから rem-001 だけを載せる。他の組み込みはタグ条件付きで、
	// タグ無しのアラートには一致しない。
	for _, r := range BuiltinRules() {
		if r.ID == "rem-001-critical-isolate" {
			e.addInMemory(r)
		}
	}
	if len(e.GetRules()) != 1 {
		t.Fatalf("rem-001 が組み込みに見つかりません（ID が変わった？）")
	}
	return e, cmd
}

// isolateResult は 1 回の実行ログから isolate_network の結果を取り出す。
func isolateResult(t *testing.T, logs []ExecutionLog) ActionResult {
	t.Helper()
	if len(logs) != 1 {
		t.Fatalf("rem-001 が 1 回実行されるはずです: got %d", len(logs))
	}
	for _, a := range logs[0].Actions {
		if a.ActionType == "isolate_network" {
			return a
		}
	}
	t.Fatalf("実行ログに isolate_network がありません: %+v", logs[0].Actions)
	return ActionResult{}
}

// AUTO_ISOLATE_DRY_RUN=true なら、rem-001 は記録だけで隔離を送らない。
// 2026-08-13 の事故（ドライランなのに隔離した）の形そのもの。
func TestRem001HonoursDryRun(t *testing.T) {
	e, cmd := rem001Engine(t, isolation.Config{UnattendedEnabled: true, DryRun: true})

	res := isolateResult(t, e.TriggerOnAlert(context.Background(), "alert-1", "agent-rhel", "ip-10-0-0-11", 9, nil))

	if cmd.count() != 0 {
		t.Fatalf("ドライランなのに隔離コマンドが送られました: %v", cmd.isolated)
	}
	if res.Success || !strings.Contains(res.Message, string(isolation.OutcomeDryRun)) {
		t.Errorf("実行ログは「ドライランで抑止」を示すはずです: %+v", res)
	}
}

// AUTO_ISOLATE_EXEMPT の端末は、修復の除外表（remediation_exclusions）に載っていなくても
// 隔離されない。ただし止めるのは Gatekeeper で、修復エンジンの IsExcluded ではない ——
// rem-001 自体は「実行」され、他のアクション（notify）は走る。
func TestRem001StopsAtTheGatekeeperForExemptHosts(t *testing.T) {
	e, cmd := rem001Engine(t, isolation.Config{UnattendedEnabled: true, Exempt: verifyExempt()})

	for _, agent := range []string{"agent-ec2", "agent-endpoint-01", "agent-endpoint-02"} {
		host := verifyHosts[agent]
		if e.IsExcluded(host) {
			t.Fatalf("前提: 修復の除外表は空なので %s は IsExcluded にならないはずです", host)
		}
		res := isolateResult(t, e.TriggerOnAlert(context.Background(), "alert-"+agent, agent, host, 10, nil))
		if res.Success || !strings.Contains(res.Message, string(isolation.OutcomeExempt)) {
			t.Errorf("%s: 除外で抑止されるはずです: %+v", host, res)
		}
	}
	if cmd.count() != 0 {
		t.Fatalf("AUTO_ISOLATE_EXEMPT の端末に隔離コマンドが送られました: %v", cmd.isolated)
	}

	// RHEL は除外一覧に無いので、DRY_RUN=false なら実際に送られる。
	// 検証 EC2 で `*` を外したときに隔離されうるのはこの形の端末。
	res := isolateResult(t, e.TriggerOnAlert(context.Background(), "alert-rhel", "agent-rhel", "ip-10-0-0-11", 9, nil))
	if !res.Success || cmd.count() != 1 {
		t.Fatalf("除外に無い端末は隔離が送られるはずです: res=%+v sent=%v", res, cmd.isolated)
	}
}

// 時間あたりの上限（既定 3 台）は rem-001 にも効く。
func TestRem001IsBoundByTheHourlyBudget(t *testing.T) {
	e, cmd := rem001Engine(t, isolation.Config{UnattendedEnabled: true})

	var refused int
	for i := 0; i < 5; i++ {
		agent := "agent-" + string(rune('a'+i))
		res := isolateResult(t, e.TriggerOnAlert(context.Background(), "alert", agent, "host-"+agent, 9, nil))
		if !res.Success && strings.Contains(res.Message, string(isolation.OutcomeRefused)) {
			refused++
		}
	}
	if got := cmd.count(); got != isolation.DefaultHourlyBudget {
		t.Fatalf("送出は上限 %d 台で止まるはずです: got %d", isolation.DefaultHourlyBudget, got)
	}
	if refused != 5-isolation.DefaultHourlyBudget {
		t.Errorf("上限を超えた分は refused で残るはずです: got %d", refused)
	}
}

// 画面の「自動応答」（settings 表の auto_response_enabled）を切れば rem-001 も止まる。
// AUTO_RESPONSE_ENABLED=false も同じ。
func TestRem001StopsWhenUnattendedIsolationIsOff(t *testing.T) {
	cases := map[string]isolation.Config{
		"AUTO_RESPONSE_ENABLED=false": {UnattendedEnabled: false},
		"auto_response_enabled=false": {UnattendedEnabled: true,
			UnattendedSwitch: func() (bool, bool) { return false, true }},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			e, cmd := rem001Engine(t, cfg)
			res := isolateResult(t, e.TriggerOnAlert(context.Background(), "alert", "agent-rhel", "ip-10-0-0-11", 10, nil))
			if cmd.count() != 0 {
				t.Fatalf("無人隔離が切られているのに送られました")
			}
			if res.Success || !strings.Contains(res.Message, string(isolation.OutcomeDisabled)) {
				t.Errorf("disabled で抑止されるはずです: %+v", res)
			}
		})
	}
}
