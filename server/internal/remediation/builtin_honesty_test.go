package remediation

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/isolation"
)

// 組み込みの修復規則が「起きていないこと」を言わない・送らないことを確かめる（台帳 P5-48）。
//
// 2026-12-03 までの組み込みは、検証 EC2 の除外 `*` に隠れていた 3 つの欠陥を持っていた:
//
//	rem-002  kill_process を pid 無しで送る → PID 0（端末が断る）。隔離が抑止されても
//	         「Ransomware auto-containment executed」の警報を書く
//	rem-003  quarantine_file をパス無しで送る（端末は開けずに失敗する）
//	rem-004  遮断のアクションが無いのに「Brute force auto-block triggered」の警報を書く

// ─── engine: 対象の無い命令は送らない ─────────────────────────────────────

func TestKillProcessWithoutAPidIsNotSent(t *testing.T) {
	e := NewEngine(nil, nil)
	for _, pid := range []string{"", "0", "not-a-number"} {
		ok, msg := e.actionKillProcess(context.Background(), "agent-1", "alert-1", pid, "suspicious")
		if ok || !strings.Contains(msg, "no target pid") {
			t.Errorf("pid=%q: 送らずに「pid が無い」で失敗するはずです: ok=%v msg=%q", pid, ok, msg)
		}
	}
}

func TestQuarantineWithoutAPathIsNotSent(t *testing.T) {
	e := NewEngine(nil, nil)
	for _, path := range []string{"", "   "} {
		ok, msg := e.actionQuarantineFile(context.Background(), "agent-1", "alert-1", path)
		if ok || !strings.Contains(msg, "no target file path") {
			t.Errorf("path=%q: 送らずに「パスが無い」で失敗するはずです: ok=%v msg=%q", path, ok, msg)
		}
	}
}

// ─── engine: requires ────────────────────────────────────────────────────

func requiresRule() *RemediationRule {
	return &RemediationRule{
		ID:      "r-requires",
		Name:    "isolate then announce",
		Enabled: true,
		Trigger: RuleTrigger{EventType: "alert", MinSeverity: 1},
		Actions: []RemediationAction{
			{Type: "isolate_network"},
			{Type: "create_alert", Params: map[string]string{"title": "isolated", "requires": "isolate_network"}},
			{Type: "notify", Params: map[string]string{"message": "isolated", "requires": "isolate_network"}},
		},
	}
}

func actionByType(log ExecutionLog, typ string) ActionResult {
	for _, a := range log.Actions {
		if a.ActionType == typ {
			return a
		}
	}
	return ActionResult{ActionType: "(missing)"}
}

// 隔離が抑止されたら、「隔離した」と言う警報と通知は走らない。
func TestRequiresSkipsAnnouncementsWhenIsolationWasSuppressed(t *testing.T) {
	cmd := &countingCommander{}
	e := NewEngine(nil, nil)
	e.SetIsolator(isolation.New(cmd, nil, isolation.Config{UnattendedEnabled: true, DryRun: true}))

	log := e.executeRule(context.Background(), requiresRule(), "alert-1", "agent-1")

	for _, typ := range []string{"create_alert", "notify"} {
		a := actionByType(log, typ)
		if a.Success || !strings.Contains(a.Message, "skipped: requires isolate_network") {
			t.Errorf("%s は隔離が抑止されたので飛ばすはずです: %+v", typ, a)
		}
	}
	// 何も起きていないが、壊れたのではなく安全弁（ドライラン）で止まったので suppressed。
	// 以前は failed で、送れなかった実行と見分けられなかった（台帳 P5-48）。
	if log.Status != "suppressed" {
		t.Errorf("ドライランで止まったので status=suppressed のはずです: %q", log.Status)
	}
}

// 隔離が送られたら、警報と通知は走る。
func TestRequiresRunsAnnouncementsWhenIsolationWasSent(t *testing.T) {
	cmd := &countingCommander{}
	e := NewEngine(nil, nil)
	e.SetIsolator(isolation.New(cmd, nil, isolation.Config{UnattendedEnabled: true}))

	log := e.executeRule(context.Background(), requiresRule(), "alert-1", "agent-1")

	if cmd.count() != 1 {
		t.Fatalf("前提: 隔離が 1 回送られるはずです: %v", cmd.isolated)
	}
	for _, typ := range []string{"create_alert", "notify"} {
		if a := actionByType(log, typ); !a.Success {
			t.Errorf("%s は隔離が送られたので走るはずです: %+v", typ, a)
		}
	}
	if log.Status != "success" {
		t.Errorf("status=success のはずです: %q", log.Status)
	}
}

// ─── 組み込み規則の形 ────────────────────────────────────────────────────

var containmentActions = map[string]bool{
	"isolate_network": true,
	"kill_process":    true,
	"quarantine_file": true,
}

// 有効な組み込みは、対象を渡せない命令を持たない（警報は pid もパスも運ばない）。
func TestEnabledBuiltinsDoNotSendTargetlessCommands(t *testing.T) {
	for _, r := range BuiltinRules() {
		if !r.Enabled {
			continue
		}
		for _, a := range r.Actions {
			switch a.Type {
			case "kill_process":
				if a.Params["pid"] == "" {
					t.Errorf("%s: kill_process に pid がありません（PID 0 を送る）", r.ID)
				}
			case "quarantine_file":
				if a.Params["file_path"] == "" {
					t.Errorf("%s: quarantine_file に file_path がありません（空のパスを送る）", r.ID)
				}
			}
		}
	}
}

// 封じ込めの命令を持つ規則の警報と通知は、その命令の成功を requires で条件にする。
// 封じ込めの命令を持たない規則は、警報を作らない（何もしていないのに 2 本目の警報を書く）。
func TestBuiltinAnnouncementsOnlySayWhatHappened(t *testing.T) {
	for _, r := range BuiltinRules() {
		contains := map[string]bool{}
		for _, a := range r.Actions {
			if containmentActions[a.Type] {
				contains[a.Type] = true
			}
		}
		for _, a := range r.Actions {
			if a.Type != "create_alert" && a.Type != "notify" {
				continue
			}
			req := a.Params["requires"]
			switch {
			case len(contains) > 0 && !contains[req]:
				t.Errorf("%s: %s が封じ込めの成功を requires にしていません（requires=%q）", r.ID, a.Type, req)
			case len(contains) == 0 && a.Type == "create_alert":
				t.Errorf("%s: 封じ込めの命令が無いのに create_alert で警報を書きます", r.ID)
			}
		}
	}
}

// rem-004 は遮断しない。名前と文面がそう言わないこと。
func TestBruteForceRuleDoesNotClaimABlock(t *testing.T) {
	for _, r := range BuiltinRules() {
		if r.ID != "rem-004-brute-force-block" {
			continue
		}
		if strings.Contains(strings.ToLower(r.Name), "block source ip") {
			t.Errorf("rem-004 の名前が遮断を名乗っています: %q", r.Name)
		}
		for _, a := range r.Actions {
			text := strings.ToLower(a.Params["message"] + " " + a.Params["title"])
			if strings.Contains(text, "block initiated") || strings.Contains(text, "auto-block triggered") {
				t.Errorf("rem-004 の文面が遮断したと言っています: %q", text)
			}
		}
		return
	}
	t.Fatal("rem-004 が見つかりません")
}

// ─── engine: requires と遅延 ─────────────────────────────────────────────

// recordingCommander は隔離と解除の両方を数える。
type recordingCommander struct {
	mu                 sync.Mutex
	isolated, released int
}

func (c *recordingCommander) IsolateEndpoint(context.Context, string, string, string, string, string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.isolated++
	return nil
}

func (c *recordingCommander) UnisolateEndpoint(context.Context, string, string, string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.released++
	return nil
}

func (c *recordingCommander) counts() (int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.isolated, c.released
}

// delayedRequiresRule は、遅延付きの隔離の後に、それを requires にした遅延付きの
// 後段を持つ規則。後段は観測できる命令（隔離の解除）にしてある。
func delayedRequiresRule() *RemediationRule {
	return &RemediationRule{
		ID:      "r-delayed-requires",
		Name:    "isolate later then act on it",
		Enabled: true,
		Trigger: RuleTrigger{EventType: "alert", MinSeverity: 1},
		Actions: []RemediationAction{
			{Type: "isolate_network", Delay: 20 * time.Millisecond},
			{Type: "un_isolate_network", Delay: 40 * time.Millisecond, Params: map[string]string{"requires": "isolate_network"}},
		},
	}
}

// 前段が遅延付きでも、前段が成功したら後段は走る。以前は予定を組む時点で
// `requires` を判定し、遅延付きの前段は成功を記録しないので、後段は必ず捨てられた
// （#2208 の Codex の指摘）。
func TestRequiresWaitsForADelayedPrerequisite(t *testing.T) {
	cmd := &recordingCommander{}
	e := NewEngine(nil, nil)
	e.SetIsolator(isolation.New(cmd, nil, isolation.Config{UnattendedEnabled: true}))

	log := e.executeRule(context.Background(), delayedRequiresRule(), "alert-1", "agent-1")
	if a := actionByType(log, "un_isolate_network"); strings.Contains(a.Message, "skipped") {
		t.Fatalf("遅延付きの前段の成功を待たずに後段を捨てた: %+v", a)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if iso, rel := cmd.counts(); iso == 1 && rel == 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	iso, rel := cmd.counts()
	t.Fatalf("隔離 %d 回・後段 %d 回（どちらも 1 回のはず）", iso, rel)
}

// 遅延付きの前段が抑止されたら、後段は走らない。
func TestRequiresSkipsWhenADelayedPrerequisiteIsSuppressed(t *testing.T) {
	cmd := &recordingCommander{}
	e := NewEngine(nil, nil)
	e.SetIsolator(isolation.New(cmd, nil, isolation.Config{UnattendedEnabled: true, DryRun: true}))

	e.executeRule(context.Background(), delayedRequiresRule(), "alert-1", "agent-1")
	time.Sleep(300 * time.Millisecond)
	if iso, rel := cmd.counts(); iso != 0 || rel != 0 {
		t.Fatalf("隔離が抑止されたのに、隔離 %d 回・後段 %d 回が送られた", iso, rel)
	}
}
