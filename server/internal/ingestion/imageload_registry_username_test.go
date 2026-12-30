package ingestion

import (
	"encoding/json"
	"testing"

	v1 "github.com/edr-platform/proto/agent/v1"
)

// image_load と registry に利用者名を載せる（P4-14）。
//
// 実測 (2026-12-08、検証 EC2、24 時間): Windows の image_load 198,860 件・
// registry 1,241 件・Linux の image_load 13,756 件が**すべて利用者名なし**だった。
// proto にも agent にも ingestion にも欄が無く、「届いて捨て」ではなく
// 「最初から送っていない」形だった。
//
// 材料は検証 EC2 の events.raw_data から写した実イベント（同日）に、agent が
// 新しく載せる username を足したもの。下の want は、その実イベントのキーに
// username が 1 つ増えた形である。

func normalizeToMap(t *testing.T, e *v1.Event) map[string]interface{} {
	t.Helper()
	var m map[string]interface{}
	if err := json.Unmarshal(normalizeEventData(e), &m); err != nil {
		t.Fatalf("normalizeEventData の出力が JSON として読めません: %v", err)
	}
	return m
}

func TestImageLoadAndRegistryCarryUsername(t *testing.T) {
	cases := []struct {
		name string
		evt  *v1.Event
		// 実イベントのキー（検証 EC2 から写した raw_data）＋ username
		keys []string
		want string
	}{
		{
			// ENDPOINT-01: {"pid": 1776, "signed": true, "signer": "", "image_loaded":
			// "C:\\Windows\\System32\\perfnet.dll", "process_name": "svchost.exe",
			// "signature_status": "valid", "process_image_path": "C:\\Windows\\System32\\svchost.exe"}
			name: "Windows image_load",
			evt: &v1.Event{Type: v1.EventType_EVENT_TYPE_IMAGE_LOAD, Payload: &v1.Event_ImageLoad{ImageLoad: &v1.ImageLoadEvent{
				ImagePath: `C:\Windows\System32\perfnet.dll`, Pid: 1776, ProcessName: "svchost.exe",
				Signed: true, SignatureStatus: "valid",
				ProcessImagePath: `C:\Windows\System32\svchost.exe`,
				Username:         `NT AUTHORITY\LOCAL SERVICE`,
			}}},
			keys: []string{"image_loaded", "pid", "process_image_path", "process_name", "signature_status", "signed", "signer", "username"},
			want: `NT AUTHORITY\LOCAL SERVICE`,
		},
		{
			// ip-10-0-0-10: {"pid": 387732, "signed": false, "signer": "", "image_loaded":
			// "/lib/x86_64-linux-gnu/security/pam_systemd.so", "process_name": "sudo",
			// "signature_status": "unknown"}
			name: "Linux image_load (dlopen)",
			evt: &v1.Event{Type: v1.EventType_EVENT_TYPE_IMAGE_LOAD, Payload: &v1.Event_ImageLoad{ImageLoad: &v1.ImageLoadEvent{
				ImagePath: "/lib/x86_64-linux-gnu/security/pam_systemd.so", Pid: 387732, ProcessName: "sudo",
				SignatureStatus: "unknown", Username: "root",
			}}},
			keys: []string{"image_loaded", "pid", "process_name", "signature_status", "signed", "signer", "username"},
			want: "root",
		},
		{
			// ENDPOINT-01（ETW 経路）: {"pid": 0, "keyPath": "HKLM\\SYSTEM\\ControlSet001\\Services\\W32Time\\Config",
			// "key_path": …同じ…, "operation": "modify", "value_data": "134411994809853114",
			// "value_name": "LastKnownGoodTime", "process_name": ""}
			name: "Windows registry (ETW)",
			evt: &v1.Event{Type: v1.EventType_EVENT_TYPE_REGISTRY, Payload: &v1.Event_Registry{Registry: &v1.RegistryEvent{
				KeyPath:   `HKLM\SYSTEM\ControlSet001\Services\W32Time\Config`,
				ValueName: "LastKnownGoodTime", ValueData: "134411994809853114",
				Action: v1.RegistryEvent_REGISTRY_ACTION_MODIFY, Pid: 1460,
				Username: `NT AUTHORITY\LOCAL SERVICE`,
			}}},
			keys: []string{"keyPath", "key_path", "operation", "pid", "process_name", "username", "value_data", "value_name"},
			want: `NT AUTHORITY\LOCAL SERVICE`,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := normalizeToMap(t, c.evt)
			if got, _ := m["username"].(string); got != c.want {
				t.Fatalf("username = %#v, want %q —— UEBA と利用者単位の画面は "+
					"raw_data の username を読む。無ければこのイベントは誰のものでもなくなる", m["username"], c.want)
			}
			// 実イベントと同じ形であること（username 以外のキーが変わっていない）。
			if len(m) != len(c.keys) {
				t.Errorf("キーの数 %d, want %d（%v）: %v", len(m), len(c.keys), c.keys, m)
			}
			for _, k := range c.keys {
				if _, ok := m[k]; !ok {
					t.Errorf("キー %q がありません: %v", k, m)
				}
			}
		})
	}
}

// 取れないときは**キーごと出さない**（TestIngestionOmitsEmptyUsername と同じ理由）。
// 1.4.57 以前の agent、既定の RegNotifyChangeKeyValue 経路（書き手を報告しない）、
// イベントより後に始まったプロセス（PID の使い回し）がこれにあたる。
func TestImageLoadAndRegistryOmitEmptyUsername(t *testing.T) {
	cases := []struct {
		name string
		evt  *v1.Event
	}{
		// ENDPOINT-02 の RegNotify 経路の実イベント（2026-12-08）:
		// {"pid": 0, "keyPath": "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services", …, "value_name": ""}
		{"registry (RegNotify 経路)", &v1.Event{Type: v1.EventType_EVENT_TYPE_REGISTRY, Payload: &v1.Event_Registry{Registry: &v1.RegistryEvent{
			KeyPath: `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services`,
			Action:  v1.RegistryEvent_REGISTRY_ACTION_MODIFY,
		}}}},
		{"image_load (1.4.57 以前)", &v1.Event{Type: v1.EventType_EVENT_TYPE_IMAGE_LOAD, Payload: &v1.Event_ImageLoad{ImageLoad: &v1.ImageLoadEvent{
			ImagePath: `C:\Windows\System32\perfnet.dll`, Pid: 1776, ProcessName: "svchost.exe",
		}}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if v, ok := normalizeToMap(t, c.evt)["username"]; ok {
				t.Errorf("username キーが出ています (値 %#v)。取れないときはキーごと出さないこと —— "+
					"空文字は「不明」ではなく「空という名の利用者」として数えられます", v)
			}
		})
	}
}
