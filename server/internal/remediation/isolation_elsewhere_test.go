package remediation

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/isolation"
	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/notification"
	dto "github.com/prometheus/client_model/go"
)

// server-detect の警報（AlertTarget.IsolationElsewhere）で、隔離を含む規則がどう走るか
// （台帳 P5-48、2026-12-14 の利用者の判断「隔離だけ外して記録」）。
//
// 以前は隔離を含む規則を**規則ごと**飛ばしていた。その結果:
//   - 同じ規則の通知など、隔離以外のアクションも走らなかった
//   - remediation_logs に行が出ず、Prometheus の isolation_elsewhere にしか残らなかった
//     （規則ごとにも警報ごとにも分からない。検証 EC2 の 1 週間の観察で rem-002 が 0 件だった）
//
// 今は隔離のアクションだけを外し、残りは走らせ、実行を記録する。
// 規則ごと飛ばす旧実装に戻すと、ここの試験は実行ログが 0 本で赤になる。

func elsewhereEngine(t *testing.T) (*Engine, *countingCommander, *fakeNotifier) {
	t.Helper()
	cmd := &countingCommander{}
	gk := isolation.New(cmd, nil, isolation.Config{
		UnattendedEnabled: true,
		HostnameResolver:  func(_ context.Context, agentID string) string { return verifyHosts[agentID] },
	})
	e := NewEngine(nil, nil)
	e.SetIsolator(gk)
	n := &fakeNotifier{channels: 1, res: notification.NotifyResult{Eligible: 1, Sent: 1}}
	e.SetNotifier(n)
	return e, cmd, n
}

func findAction(t *testing.T, l ExecutionLog, typ string) ActionResult {
	t.Helper()
	for _, a := range l.Actions {
		if a.ActionType == typ {
			return a
		}
	}
	t.Fatalf("実行ログに %s がありません: %+v", typ, l.Actions)
	return ActionResult{}
}

var detectTarget = AlertTarget{IsolationElsewhere: true}

// 隔離と、隔離に依らない通知を持つ規則。server-detect の警報では、隔離だけを外して
// 通知は送る。隔離は送らない。実行は status=isolation_elsewhere で残る。
func TestElsewhereRemovesOnlyTheIsolationAction(t *testing.T) {
	e, cmd, n := elsewhereEngine(t)
	e.addInMemory(&RemediationRule{
		ID: "r-isolate-and-notify", Name: "isolate and notify", Enabled: true,
		Trigger: RuleTrigger{EventType: "alert", MinSeverity: 9},
		Actions: []RemediationAction{
			{Type: "isolate_network"},
			{Type: "notify", Params: map[string]string{"message": "critical alert"}},
		},
	})

	logs := e.TriggerOnAlertWithTarget(context.Background(), "alert-1", "agent-rhel", "ip-10-0-0-11", 9, nil, detectTarget)
	if len(logs) != 1 {
		t.Fatalf("隔離を含む規則も実行ログを 1 本残すはず（以前は規則ごと飛ばして 0 本）: %d", len(logs))
	}
	l := logs[0]
	if l.Status != IsolationElsewhereStatus {
		t.Errorf("status = %q, want %q", l.Status, IsolationElsewhereStatus)
	}
	iso := findAction(t, l, "isolate_network")
	if iso.Success || !iso.Skipped || !iso.IsolationElsewhere {
		t.Errorf("隔離は外した印で残るはず: %+v", iso)
	}
	if !strings.Contains(iso.Message, "isolation_elsewhere") {
		t.Errorf("隔離のメッセージに理由が無い: %q", iso.Message)
	}
	if !findAction(t, l, "notify").Success || len(n.got) != 1 {
		t.Errorf("隔離に依らない通知は送るはず: notified=%d", len(n.got))
	}
	if cmd.count() != 0 {
		t.Errorf("server-detect の警報で隔離を送った: %v", cmd.isolated)
	}
	if e.executionIsolated(l) {
		t.Errorf("隔離していない実行を隔離済みと読んだ")
	}
}

// rem-002 は通知・警報が `requires: isolate_network`（文面が「隔離した」と言い切る）。
// 隔離を外したので、それらは見送る。それでも実行は記録に残る（観察で 0 件だった穴）。
func TestElsewhereRem002IsRecordedWithoutClaimingIsolation(t *testing.T) {
	e, cmd, n := elsewhereEngine(t)
	for _, r := range BuiltinRules() {
		if r.ID == "rem-002-ransomware-response" {
			r.Enabled = true
			e.addInMemory(r)
		}
	}
	logs := e.TriggerOnAlertWithTarget(context.Background(), "alert-fb", "agent-rhel", "ip-10-0-0-11", 8, []string{"T1486"}, detectTarget)
	if len(logs) != 1 || logs[0].RuleID != "rem-002-ransomware-response" {
		t.Fatalf("rem-002 の実行が記録に残るはず: %+v", logs)
	}
	if logs[0].Status != IsolationElsewhereStatus {
		t.Errorf("status = %q, want %q（failed ではない。壊れたものは無い）", logs[0].Status, IsolationElsewhereStatus)
	}
	for _, typ := range []string{"create_alert", "notify"} {
		if a := findAction(t, logs[0], typ); a.Success || !a.Skipped || !strings.Contains(a.Message, "decided by server-detect") {
			t.Errorf("%s は隔離が前提なので、理由を書いて見送るはず: %+v", typ, a)
		}
	}
	if len(n.got) != 0 || cmd.count() != 0 {
		t.Errorf("隔離も「隔離した」通知も送らないはず: notified=%d isolated=%d", len(n.got), cmd.count())
	}
}

// 隔離を外した実行は、別の鍵で冷却を刻む。同じ鍵だと、server-detect の警報の直後に
// 来た api 自身の警報で rem-001 が冷却に止められ、隔離されない。
func TestElsewhereRunDoesNotCoolDownTheRealIsolation(t *testing.T) {
	e, cmd := rem001Engine(t, isolation.Config{UnattendedEnabled: true})
	if logs := e.TriggerOnAlertWithTarget(context.Background(), "detect", "agent-rhel", "ip-10-0-0-11", 9, nil, detectTarget); len(logs) != 1 {
		t.Fatalf("server-detect の警報で rem-001 の実行が残るはず: %d", len(logs))
	}
	logs := e.TriggerOnAlert(context.Background(), "api", "agent-rhel", "ip-10-0-0-11", 9, nil)
	if len(logs) != 1 || cmd.count() != 1 {
		t.Fatalf("api 自身の警報では rem-001 が隔離するはず（冷却を共有しない）: logs=%d isolated=%d", len(logs), cmd.count())
	}
	// 同じ経路の 2 本目は冷却で止まる（記録や通知を連打しない）。
	if logs := e.TriggerOnAlertWithTarget(context.Background(), "detect-2", "agent-rhel", "ip-10-0-0-11", 9, nil, detectTarget); len(logs) != 0 {
		t.Errorf("隔離を外した実行も冷却に従うはず: %d", len(logs))
	}
}

// 観察モードでも同じ: 当たったことは observed で残り、隔離は「この経路では送らない」と書く。
func TestElsewhereInObserveModeSaysIsolationIsNotThisPaths(t *testing.T) {
	e, cmd, n := elsewhereEngine(t)
	for _, r := range BuiltinRules() {
		if r.ID == "rem-002-ransomware-response" {
			e.addInMemory(r) // 既定で無効のまま
		}
	}
	if unknown := e.SetObserveRules([]string{"rem-002-ransomware-response"}); len(unknown) != 0 {
		t.Fatalf("unknown: %v", unknown)
	}
	logs := e.TriggerOnAlertWithTarget(context.Background(), "alert-fb", "agent-rhel", "ip-10-0-0-11", 8, []string{"t1486"}, detectTarget)
	if len(logs) != 1 || logs[0].Status != ObservedStatus {
		t.Fatalf("観察で当たった rem-002 が observed で残るはず（以前は 0 件）: %+v", logs)
	}
	iso := findAction(t, logs[0], "isolate_network")
	if !iso.IsolationElsewhere || strings.Contains(iso.Message, "would ask") {
		t.Errorf("観察の記録が、この経路では送らない隔離を「送るはずだった」と書いている: %+v", iso)
	}
	if len(n.got) != 0 || cmd.count() != 0 {
		t.Errorf("観察モードで何かを送った")
	}
}

// status: 外した隔離を除いた残りで決め、残りの失敗は隠さない。
func TestExecutionStatusWithIsolationElsewhere(t *testing.T) {
	away := ActionResult{ActionType: "isolate_network", Skipped: true, IsolationElsewhere: true}
	ok := ActionResult{ActionType: "notify", Success: true}
	skipped := ActionResult{ActionType: "notify", Skipped: true}
	failed := ActionResult{ActionType: "webhook"}
	cases := []struct {
		name    string
		actions []ActionResult
		success int
		want    string
	}{
		{"隔離だけの規則", []ActionResult{away}, 0, IsolationElsewhereStatus},
		{"残りが成功", []ActionResult{away, ok}, 1, IsolationElsewhereStatus},
		{"残りは requires の見送り", []ActionResult{away, skipped}, 0, IsolationElsewhereStatus},
		{"残りが失敗", []ActionResult{away, failed}, 0, "failed"},
		{"残りが一部失敗", []ActionResult{away, ok, failed}, 1, "partial"},
		{"外していなければ今までどおり", []ActionResult{ok, skipped}, 1, "partial"},
	}
	for _, c := range cases {
		if got := executionStatus(c.actions, c.success, len(c.actions)); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// remediation_logs.actions_result に印が載る（規則・警報ごとに引ける）。
func TestActionsJSONCarriesIsolationElsewhere(t *testing.T) {
	j := buildActionsJSON([]ActionResult{{ActionType: "isolate_network", Skipped: true, IsolationElsewhere: true, Duration: time.Millisecond}})
	if !strings.Contains(j, `"isolation_elsewhere":true`) {
		t.Errorf("actions_result に isolation_elsewhere が無い: %s", j)
	}
}

// outcome は 1 つの実行に 1 つ: 隔離を外した実行は isolation_elsewhere だけを数え、
// executed とも、冷却で落ちた分（cooldown）とも二重にしない。
func TestElsewhereCountsOneOutcomePerRun(t *testing.T) {
	e, _ := rem001Engine(t, isolation.Config{UnattendedEnabled: true})
	c := func(o string) float64 {
		var m dto.Metric
		if err := metrics.RemediationTriggers.WithLabelValues(o).Write(&m); err != nil {
			t.Fatalf("read %s: %v", o, err)
		}
		return m.GetCounter().GetValue()
	}
	el, ex, cd := c("isolation_elsewhere"), c("executed"), c("cooldown")

	e.TriggerOnAlertWithTarget(context.Background(), "d1", "agent-rhel", "ip-10-0-0-11", 9, nil, detectTarget)
	e.TriggerOnAlertWithTarget(context.Background(), "d2", "agent-rhel", "ip-10-0-0-11", 9, nil, detectTarget) // 冷却

	if got := c("isolation_elsewhere") - el; got != 1 {
		t.Errorf("isolation_elsewhere = %v, want 1（冷却で落ちた 2 本目は数えない）", got)
	}
	if got := c("executed") - ex; got != 0 {
		t.Errorf("executed = %v, want 0（isolation_elsewhere と二重に数えない）", got)
	}
	if got := c("cooldown") - cd; got != 1 {
		t.Errorf("cooldown = %v, want 1", got)
	}
}
