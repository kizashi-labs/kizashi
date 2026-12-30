package detection

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/edr-platform/server/internal/remediation"
)

func detectAlertJSON(t *testing.T, a *StoredAlert) []byte {
	t.Helper()
	b, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// server-detect が publishAlert で流す StoredAlert（Go のフィールド名の JSON）を、
// 修復の入力に読み替えられること。IOC の警報は ioc と種類のタグ、元のイベントの
// パスと pid を持つ（台帳 P5-48）。
func TestDetectIOCAlertBecomesARemediationInput(t *testing.T) {
	flat := map[string]interface{}{"path": "/tmp/evil.bin", "pid": float64(1234567), "process_name": "curl", "sha256": "abc"}
	alert := &StoredAlert{
		ID: "a-1", AgentID: "agent-1", Hostname: "h1", Severity: 8, Status: "open", Source: AlertSourceIOC,
		RuleName: "IOCマッチ: hash", MITRETech: "T1071",
		RawEvent: iocMatchRawEvent(flat, IOCMatch{IOC: IOCRecord{Type: "hash", Value: "abc", Severity: 8}, MatchedOn: "sha256", Value: "abc"}),
	}
	a, tags, target, ok := detectAlertForRemediation("alerts.a-1", detectAlertJSON(t, alert))
	if !ok {
		t.Fatal("server-detect の警報を読めませんでした")
	}
	if a.AgentID != "agent-1" || a.Severity != 8 || a.Hostname != "h1" {
		t.Errorf("警報: %+v", a)
	}
	want := map[string]bool{"T1071": true, "ioc": true, "hash": true}
	for _, tg := range tags {
		delete(want, tg)
	}
	if len(want) > 0 {
		t.Errorf("タグが足りません: 無い=%v 得た=%v", want, tags)
	}
	if target.FilePath != "/tmp/evil.bin" || target.PID != "1234567" || target.ProcessName != "curl" {
		t.Errorf("対象: %+v", target)
	}
	if !target.IsolationElsewhere {
		t.Error("server-detect の警報では隔離を渡さない印が立っていません")
	}

	// 組み込みの rem-003（ハッシュの IOC で検疫）の条件に当たる形になっていること。
	e := remediation.NewEngine(nil, nil)
	remediation.LoadBuiltins(e)
	// 組み込みの切り替えはメモリ上だけ（保存できない旨のエラーが返る）。
	if ok, _ := e.EnableRule(context.Background(), "rem-003-malware-quarantine", true); !ok {
		t.Fatal("rem-003 を有効にできません")
	}
	logs := e.TriggerOnAlertWithTarget(context.Background(), a.ID, a.AgentID, a.Hostname, a.Severity, tags, target)
	if len(logs) != 1 || logs[0].RuleID != "rem-003-malware-quarantine" {
		t.Fatalf("rem-003 だけが走るはずです: %+v", logs)
	}
	if msg := logs[0].Actions[0].Message; msg == "quarantine not sent: no target file path" {
		t.Errorf("対象のパスが渡っていません: %s", msg)
	}
}

// 同じ接頭辞の別の話題（alerts.new など）や、api 自身の警報は拾わない。
func TestDetectAlertSubscriptionIgnoresOtherAlertSubjects(t *testing.T) {
	alert := &StoredAlert{ID: "a-2", AgentID: "agent-1", Severity: 9, Status: "open"}
	data := detectAlertJSON(t, alert)
	if _, _, _, ok := detectAlertForRemediation("alerts.new", data); ok {
		t.Error("alerts.new を server-detect の警報として拾いました")
	}
	if _, _, _, ok := detectAlertForRemediation("alerts.a-2", []byte(`{"alert_id":"a-2","severity":9}`)); ok {
		t.Error("StoredAlert でない形を拾いました")
	}
	// AI の分析の後の流し直し（runAIAnalysis）は同じ警報の更新なので拾わない。
	for _, upd := range []*StoredAlert{
		{ID: "a-4", AgentID: "agent-1", Severity: 9, Status: "false_positive", AIAnalysis: &ThreatAnalysis{IsFalsePositive: true}},
		{ID: "a-5", AgentID: "agent-1", Severity: 9, Status: "open", AIAnalysis: &ThreatAnalysis{}},
		{ID: "a-6", AgentID: "agent-1", Severity: 9, Status: "investigating"},
	} {
		if _, _, _, ok := detectAlertForRemediation("alerts."+upd.ID, detectAlertJSON(t, upd)); ok {
			t.Errorf("AI の分析後の流し直し（%s, status=%s）を新しい警報として拾いました", upd.ID, upd.Status)
		}
	}
	standby := &StoredAlert{ID: "a-3", AgentID: "agent-1", Severity: 9, Status: "open", Source: AlertSourceStatefulStandby}
	if _, _, _, ok := detectAlertForRemediation("alerts.a-3", detectAlertJSON(t, standby)); ok {
		t.Error("api 自身（待機系）の警報を拾いました（作ったところで既に修復へ渡している）")
	}
}

// server-detect の警報では、隔離を含む規則（rem-001）は隔離だけを外して走る（利用者の判断。
// 2026-12-14 までは規則ごと飛ばし、記録も残らなかった。台帳 P5-48）。隔離を含まない
// 規則（rem-004 の通知）は今までどおり走る。
func TestDetectAlertsDoNotDriveIsolationRules(t *testing.T) {
	e := remediation.NewEngine(nil, nil)
	remediation.LoadBuiltins(e)
	tags := []string{"T1110"} // 深刻度 10 なら rem-001 と rem-004 の両方に当たる

	logs := e.TriggerOnAlertWithTarget(context.Background(), "a", "agent-1", "h", 10, tags, remediation.AlertTarget{IsolationElsewhere: true})
	if len(logs) != 2 {
		t.Fatalf("rem-001（隔離を外して）と rem-004 の 2 本が記録に残るはず: %+v", logs)
	}
	for _, l := range logs {
		for _, a := range l.Actions {
			if a.ActionType == "isolate_network" && (a.Success || !a.IsolationElsewhere) {
				t.Errorf("server-detect の警報で隔離を外していない: %s %+v", l.RuleID, a)
			}
		}
		if l.RuleID == "rem-001-critical-isolate" && l.Status != remediation.IsolationElsewhereStatus {
			t.Errorf("rem-001 の status = %q, want %q", l.Status, remediation.IsolationElsewhereStatus)
		}
	}
	// 印が無ければ（api 自身の警報）、今までどおり rem-001 も走る。
	logs = e.TriggerOnAlertWithTarget(context.Background(), "b", "agent-2", "h", 10, tags, remediation.AlertTarget{})
	if len(logs) != 2 {
		t.Errorf("api の警報では rem-001 と rem-004 が走るはず: %d", len(logs))
	}
}
