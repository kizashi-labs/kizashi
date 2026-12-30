package ingestion

import (
	"strings"
	"testing"

	v1 "github.com/edr-platform/proto/agent/v1"
)

// 保存（raw_data）と配信（NATS → 検知 → alerts.raw_event）の両方で、コマンドの
// 中のトークンが伏せられ、検知が読む部分は残ること。
func TestEventPayloadsDoNotCarrySecrets(t *testing.T) {
	secret := "github_pat_" + strings.Repeat("A1b2", 20)
	evt := &v1.Event{
		Type: v1.EventType_EVENT_TYPE_PROCESS,
		Payload: &v1.Event_Process{Process: &v1.ProcessEvent{
			ProcessName: "curl", ImagePath: "/usr/bin/curl",
			CommandLine: "curl -o /tmp/x -H Authorization: Bearer " + secret + " https://api.github.com/",
		}},
	}
	published, err := (&Server{}).marshalEventPayload("a", "linux", "process", "e", evt)
	if err != nil {
		t.Fatal(err)
	}
	for name, got := range map[string]string{"保存": string(normalizeEventData(evt)), "配信": string(published)} {
		if strings.Contains(got, secret) {
			t.Errorf("%s する中身に値が残っています: %s", name, got)
		}
		if !strings.Contains(got, "curl -o /tmp/x -H Authorization: Bearer github_pat_*** https://api.github.com/") {
			t.Errorf("%s する中身から、検知が読む部分が消えました: %s", name, got)
		}
	}

	// "<種別>:<uuid>:<json>" の形で届くイベントは、別の return で返る。
	enc := &v1.Event{Id: `tamper:u:{"command_line":"x --password=` + "test" + `Hunter2x"}`}
	if got := string(normalizeEventData(enc)); strings.Contains(got, "Hunter2x") {
		t.Errorf("Id に JSON を入れる形で値が残っています: %s", got)
	}
}
