package collector

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	v1 "github.com/edr-platform/proto/agent/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// remoteThreadPayload is the JSON carried by a create_remote_thread event: one
// process created a thread inside a DIFFERENT process. On Windows this is the
// Kernel-Process ETW ThreadStart where the event-header PID (the creator) differs
// from the payload PID (the thread's owning process) — the CreateRemoteThread /
// process-hollowing injection primitive (T1055.012 / Sysmon EID8). The server's
// detection engine matches SourceImage/TargetImage SigmaHQ rules against it.
type remoteThreadPayload struct {
	SourcePID   int    `json:"source_pid"`   // creator process (called CreateRemoteThread)
	SourceImage string `json:"source_image"` // creator image path
	TargetPID   int    `json:"target_pid"`   // process the new thread runs in
	TargetImage string `json:"target_image"` // target image path
	// TargetProcessAgeMs は、対象プロセスが起動してからこのスレッドが作られる
	// までのミリ秒。分からないときは出さない（0 を書かない —— 0 は「起動と同時」
	// を意味してしまう）。
	//
	// ★**なぜ要るのか。** 実測 (2026-11-17、検証 Windows 2 台) では、届いた
	// `create_remote_thread` 922 件**すべて**が対象プロセスの起動から 5 秒以内
	// で、5 秒を超えるものは 1 件も無かった（±1 秒が 548 件）。つまりいま
	// 届いているのは実質「子プロセスの最初のスレッド」で、この種別の規則 13 本が
	// 想定している「既存プロセスへの注入」ではない。**どちらなのかを後から
	// 測れるように、齢そのものを載せる。** プロセスのくり抜き（hollowing）は
	// 起動直後に注入するので、齢だけでは両者を分けられない —— だからここでは
	// 事実（齢）だけを運び、判定はしない。
	TargetProcessAgeMs *int64 `json:"target_process_age_ms,omitempty"`
}

// WithTargetProcessAge は対象プロセスの齢を添えた写しを返す。負の齢（時計の
// ずれ）は添えない。
func (p remoteThreadPayload) WithTargetProcessAge(age time.Duration) remoteThreadPayload {
	if age < 0 {
		return p
	}
	ms := age.Milliseconds()
	p.TargetProcessAgeMs = &ms
	return p
}

// RemoteThreadPayload constructs the payload for a create_remote_thread event.
func RemoteThreadPayload(sourcePID int, sourceImage string, targetPID int, targetImage string) remoteThreadPayload {
	return remoteThreadPayload{
		SourcePID:   sourcePID,
		SourceImage: sourceImage,
		TargetPID:   targetPID,
		TargetImage: targetImage,
	}
}

// BuildRemoteThreadEvent encodes a cross-process thread creation into an
// EventBatch using the same "<type>:<uuid>:<json>" ID wire format as
// credential_access / memory findings (EVENT_TYPE_LOG), so it flows through the
// existing ingestion prefix-promotion with no proto change. Returns nil if the
// payload cannot be serialised.
func BuildRemoteThreadEvent(agentID string, payload remoteThreadPayload) *v1.EventBatch {
	data, err := json.Marshal(payload)
	if err != nil {
		slog.Warn("[remote_thread] イベントのシリアライズ失敗", "error", err)
		return nil
	}
	eventID := fmt.Sprintf("create_remote_thread:%s:%s", newEventID(), string(data))
	return &v1.EventBatch{
		AgentId: agentID,
		Events: []*v1.Event{{
			Id:        eventID,
			Timestamp: timestamppb.New(time.Now()),
			Type:      v1.EventType_EVENT_TYPE_LOG,
		}},
	}
}
