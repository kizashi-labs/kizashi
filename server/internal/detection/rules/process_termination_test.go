package rules

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

const processBurstRuleName = "短時間の大量プロセス生成（コードインジェクション疑い）"

var (
	shippedBurstOnce    sync.Once
	shippedBurstContent string
	shippedBurstErr     error
)

// shippedProcessBurstContent は rulepacks/core.json の本文をそのまま返す。
func shippedProcessBurstContent() string {
	shippedBurstOnce.Do(func() {
		raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "rulepacks", "core.json"))
		if err != nil {
			shippedBurstErr = err
			return
		}
		var pack struct {
			Rules []struct {
				Name    string `json:"name"`
				Content string `json:"content"`
			} `json:"rules"`
		}
		if err := json.Unmarshal(raw, &pack); err != nil {
			shippedBurstErr = err
			return
		}
		for _, r := range pack.Rules {
			if r.Name == processBurstRuleName {
				shippedBurstContent = r.Content
				return
			}
		}
		shippedBurstErr = fmt.Errorf("rulepacks/core.json に %q がありません", processBurstRuleName)
	})
	if shippedBurstErr != nil {
		panic(shippedBurstErr)
	}
	return shippedBurstContent
}

func TestSigmaEventTypeSplitsTermination(t *testing.T) {
	cases := []struct {
		flat map[string]interface{}
		want string
	}{
		{map[string]interface{}{"type": "process", "action": "create"}, "process"},
		{map[string]interface{}{"type": "process", "action": "terminate"}, ProcessTerminationType},
		{map[string]interface{}{"type": "process"}, "process"},
		{map[string]interface{}{"type": "file", "action": "terminate"}, "file"},
	}
	for _, c := range cases {
		if got := SigmaEventType(c.flat); got != c.want {
			t.Errorf("%v → %q, want %q", c.flat, got, c.want)
		}
	}
}

// 実物（検証 EC2 の警報 raw_event、2026-12-09、ip-10-0-0-10）から写した終了イベント。
// 起動で 1 回鳴ったルールが、同じプロセスの終了でもう 1 回鳴っていた（30 日で 50 件中 13 件）。
func terminatedSystemdRunGen(action string) map[string]interface{} {
	return map[string]interface{}{
		"type": "process", "platform": "linux", "agent_id": "9ed28fec",
		"action": action, "EventType": action, "Operation": action,
		"Image": `\systemd-run-gen`, "image": "systemd-run-gen", "image_path": "systemd-run-gen",
		"ProcessName": "systemd-run-gen", "process_name": "systemd-run-gen",
		"ParentImage": "/usr/lib/systemd/systemd", "parent_image": "/usr/lib/systemd/systemd",
		"CommandLine": "", "command_line": "", "User": "root", "SubjectUserName": "root",
		"pid": 952106, "ProcessId": 952106, "ppid": 952086, "ParentProcessId": 952086,
	}
}

const systemdRunSigma = `title: systemd-run (process_creation)
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    Image|contains: systemd-run
  condition: selection
level: medium`

// detect（RuleEngine）は、終了イベントに process_creation のルールを当てない。
func TestRuleEngineDoesNotMatchProcessCreationOnTermination(t *testing.T) {
	e := NewRuleEngine()
	e.LoadRules([]*DetectionRule{{ID: "sr", Name: "systemd-run", Type: "sigma", Enabled: true, Severity: 5, Content: systemdRunSigma}})

	m, err := e.Evaluate(context.Background(), terminatedSystemdRunGen("create"))
	if err != nil || !hasRule(m, "sr") {
		t.Fatalf("前提: 起動では当たるはず（err=%v）", err)
	}
	m, err = e.Evaluate(context.Background(), terminatedSystemdRunGen("terminate"))
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(m, "sr") {
		t.Fatal("process_creation のルールが終了イベントに当たった（同じプロセスで 2 回鳴る）")
	}
}

// 「短時間の大量プロセス生成」は起動だけを数える。検証 EC2 の 30 日で 1,546 件中
// 920 件が、終了イベントを引き金に鳴っていた（起動と終了を足して 100 件）。
func TestProcessBurstCountsOnlyCreations(t *testing.T) {
	t.Skip("公開版は rulepacks/core.json を同梱しない（読むルールが無い）")
	base := time.Now().Add(-time.Minute)
	feed := func(actions ...string) bool {
		e := processBurstEngine()
		fired := false
		for i := 0; i < 60; i++ {
			for j, a := range actions {
				ev := processStart(i)
				ev["action"] = a
				m, err := e.EvaluateForTenantAt(context.Background(), ev, "", base.Add(time.Duration(2*i+j)*10*time.Millisecond))
				if err != nil {
					t.Fatal(err)
				}
				fired = fired || hasRule(m, "burst")
			}
		}
		return fired
	}
	if feed("create", "terminate") {
		t.Error("起動 60 件＋終了 60 件（1.2 秒）で鳴った。終了を数えている")
	}
	if !feed("create", "create") {
		t.Error("前提: 起動 120 件（1.2 秒）なら鳴るはず")
	}
}
