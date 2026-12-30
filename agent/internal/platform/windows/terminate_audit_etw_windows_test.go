//go:build windows

package windows

import (
	"os"
	"testing"

	"github.com/edr-platform/agent/internal/killattr"
	etw "github.com/edr-platform/agent/internal/platform/windows/etw"
)

func auditEvent(id uint16, caller uint32, data map[string]string) *etw.Event {
	e := &etw.Event{EventData: data}
	e.System.EventID = id
	e.System.Execution.ProcessID = caller
	return e
}

// 別プロセスの終了は、殺された PID をキーに殺した側の PID を残す。
// ReturnCode が失敗でも残す（撃とうとした事実そのものが要る）。
func TestKillAuditRecordsKiller(t *testing.T) {
	c := &ETWKillAuditCollector{}
	const target, caller = 910001, 910002
	c.handleETWEvent(auditEvent(etwAuditTerminateProcessID, caller,
		map[string]string{"TargetProcessId": "910001", "ReturnCode": "0xC0000022"}))

	k, ok := killattr.Lookup(target)
	if !ok || k.PID != caller {
		t.Fatalf("殺した側が記録されていません: %+v, %v", k, ok)
	}
}

// 他のイベント・自分自身の終了・対象 PID の無いイベントは記録しない。
func TestKillAuditIgnoresNonKills(t *testing.T) {
	c := &ETWKillAuditCollector{}
	cases := []struct {
		name   string
		ev     *etw.Event
		target uint32
	}{
		{"OpenProcess の監査", auditEvent(5, 920002, map[string]string{"TargetProcessId": "920001"}), 920001},
		{"自分自身の終了", auditEvent(etwAuditTerminateProcessID, 920021,
			map[string]string{"TargetProcessId": "920021"}), 920021},
		{"対象 PID が無い", auditEvent(etwAuditTerminateProcessID, 920032, map[string]string{}), 0},
	}
	for _, tc := range cases {
		c.handleETWEvent(tc.ev)
		if tc.target == 0 {
			continue
		}
		if k, ok := killattr.Lookup(tc.target); ok {
			t.Errorf("%s: 記録してはいけないものを記録しました: %+v", tc.name, k)
		}
	}
}

func TestAuditTargetPIDSpellings(t *testing.T) {
	for _, key := range []string{"TargetProcessId", "TargetProcessID", "TargetPid"} {
		if v, ok := auditTargetPID(map[string]string{key: "0x10"}); !ok || v != 16 {
			t.Errorf("%s=0x10 → %d, %v; want 16", key, v, ok)
		}
	}
	if _, ok := auditTargetPID(map[string]string{"ProcessId": "16"}); ok {
		t.Error("対象 PID ではない欄を対象として読みました")
	}
}

// 既定では動かない。
func TestKillAuditIsOptIn(t *testing.T) {
	os.Unsetenv(KillAuditEnv)
	if KillAuditEnabled() {
		t.Error("EDR_AGENT_KILL_AUDIT 未設定で有効になっています")
	}
	t.Setenv(KillAuditEnv, "1")
	if !KillAuditEnabled() {
		t.Error("EDR_AGENT_KILL_AUDIT=1 で有効になりません")
	}
}
