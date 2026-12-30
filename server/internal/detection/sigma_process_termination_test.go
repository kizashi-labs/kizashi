package detection

import "testing"

// 実物（検証 EC2 の警報 raw_event、2026-12-09、ip-10-0-0-10）。api の
// 「Linux systemd Service Persistence」（ビルトイン、process_creation）が、
// systemd-run-generator の**終了**でもう一度鳴っていた（30 日で 50 件中 13 件。台帳 P4-14）。
func systemdRunGenEvent(action string) map[string]interface{} {
	return map[string]interface{}{
		"type": "process", "platform": "linux", "agent_id": "9ed28fec-3e61-4f7f-8626-d1a782e6ae9c",
		"hostname": "ip-10-0-0-10", "action": action, "EventType": action, "Operation": action,
		"Image": `\systemd-run-gen`, "image": "systemd-run-gen", "image_path": "systemd-run-gen",
		"ProcessName": "systemd-run-gen", "process_name": "systemd-run-gen",
		"ParentImage": "/usr/lib/systemd/systemd", "parent_image": "/usr/lib/systemd/systemd",
		"parent_name": "systemd", "AncestorImages": "/usr/lib/systemd/systemd",
		"CommandLine": "", "command_line": "", "User": "root", "SubjectUserName": "root",
		"pid": 952106, "ProcessId": 952106, "ppid": 952086, "ParentProcessId": 952086,
	}
}

func TestBuiltinProcessCreationRuleIgnoresTermination(t *testing.T) {
	t.Setenv("EDR_SIGMA_CATEGORY_GATE", "1")
	e := NewSigmaEvaluator()
	LoadBuiltinRules(e)
	const title = "Linux systemd Service Persistence"
	hit := func(action string) bool {
		for _, m := range e.EvaluateEvent(systemdRunGenEvent(action)) {
			if m.RuleTitle == title {
				return true
			}
		}
		return false
	}
	if !hit("create") {
		t.Fatalf("前提: 起動では %q が当たるはず（この試験が何も測っていない）", title)
	}
	if hit("terminate") {
		t.Fatalf("%q が終了イベントに当たった（同じプロセスで 2 回鳴る）", title)
	}
}

// 終了イベントは、process_termination を宣言したルールとだけ両立する。
func TestCategoryCompatibleForTermination(t *testing.T) {
	if categoryCompatible("process_termination", "process_creation") {
		t.Error("終了が process_creation と両立している")
	}
	if !categoryCompatible("process_termination", "process_termination") {
		t.Error("終了が process_termination と両立しない")
	}
	if !categoryCompatible("process_termination", "") {
		t.Error("カテゴリ無しのルールは常に両立するはず")
	}
}
