package collector

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	v1 "github.com/edr-platform/proto/agent/v1"
)

// The create_remote_thread finding must ride the same "<type>:<uuid>:<json>" ID
// wire format as credential_access so the server's prefix-promotion decodes it
// with no proto change. A malformed ID or payload = the injection event is
// silently dropped, so pin the shape.
func TestBuildRemoteThreadEvent(t *testing.T) {
	batch := BuildRemoteThreadEvent("agent-1", RemoteThreadPayload(
		1234, `C:\Users\victim\AppData\Local\Temp\evil.exe`,
		5678, `C:\Windows\System32\svchost.exe`))
	if batch == nil {
		t.Fatal("BuildRemoteThreadEvent returned nil")
	}
	if batch.GetAgentId() != "agent-1" || len(batch.GetEvents()) != 1 {
		t.Fatalf("unexpected batch: agent=%s events=%d", batch.GetAgentId(), len(batch.GetEvents()))
	}
	evt := batch.GetEvents()[0]
	if evt.GetType() != v1.EventType_EVENT_TYPE_LOG {
		t.Errorf("event type = %v, want LOG", evt.GetType())
	}

	id := evt.GetId()
	if !strings.HasPrefix(id, "create_remote_thread:") {
		t.Fatalf("id must carry the create_remote_thread prefix, got %q", id)
	}
	// Server extracts the 3rd colon-delimited segment as the JSON payload.
	parts := strings.SplitN(id, ":", 3)
	if len(parts) != 3 {
		t.Fatalf("id must be <type>:<uuid>:<json>, got %q", id)
	}
	var p struct {
		SourcePID   int    `json:"source_pid"`
		SourceImage string `json:"source_image"`
		TargetPID   int    `json:"target_pid"`
		TargetImage string `json:"target_image"`
	}
	if err := json.Unmarshal([]byte(parts[2]), &p); err != nil {
		t.Fatalf("payload is not valid JSON: %v", err)
	}
	if p.SourcePID != 1234 || p.TargetPID != 5678 {
		t.Errorf("PIDs not preserved: %+v", p)
	}
	if !strings.Contains(p.SourceImage, "evil.exe") || !strings.HasSuffix(p.TargetImage, `svchost.exe`) {
		t.Errorf("images not preserved: %+v", p)
	}
}

// 齢は、分かったときだけ載る。**0 を書かない** —— `target_process_age_ms: 0` は
// 「起動と同時」を意味してしまい、「分からない」と区別できなくなる。
func TestRemoteThreadPayloadOmitsUnknownAge(t *testing.T) {
	batch := BuildRemoteThreadEvent("agent-1", RemoteThreadPayload(
		100, `C:\Users\u\beacon.exe`, 200, `C:\Windows\System32\svchost.exe`))
	if batch == nil {
		t.Fatal("イベントが作れません")
	}
	id := batch.Events[0].GetId()
	if strings.Contains(id, "target_process_age_ms") {
		t.Errorf("齢が分からないのに項目が出ています: %s", id)
	}

	batch = BuildRemoteThreadEvent("agent-1", RemoteThreadPayload(
		100, `C:\Users\u\beacon.exe`, 200, `C:\Windows\System32\svchost.exe`).
		WithTargetProcessAge(1500*time.Millisecond))
	if batch == nil {
		t.Fatal("イベントが作れません")
	}
	id = batch.Events[0].GetId()
	if !strings.Contains(id, `"target_process_age_ms":1500`) {
		t.Errorf("齢が載っていません: %s", id)
	}

	// 負の齢（時計のずれ）は載せない。
	batch = BuildRemoteThreadEvent("agent-1", RemoteThreadPayload(
		100, `C:\Users\u\beacon.exe`, 200, `C:\Windows\System32\svchost.exe`).
		WithTargetProcessAge(-time.Second))
	if batch == nil {
		t.Fatal("イベントが作れません")
	}
	if strings.Contains(batch.Events[0].GetId(), "target_process_age_ms") {
		t.Errorf("負の齢が載っています: %s", batch.Events[0].GetId())
	}

	// 起動と同時（0）は、分かった事実なので載る。
	batch = BuildRemoteThreadEvent("agent-1", RemoteThreadPayload(
		100, `C:\Users\u\beacon.exe`, 200, `C:\Windows\System32\svchost.exe`).
		WithTargetProcessAge(0))
	if batch == nil {
		t.Fatal("イベントが作れません")
	}
	if !strings.Contains(batch.Events[0].GetId(), `"target_process_age_ms":0`) {
		t.Errorf("0 ミリ秒が載っていません: %s", batch.Events[0].GetId())
	}
}
