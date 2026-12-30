package rules

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// stage_N_count（段階ごとの件数）が効くこと。
//
// この指定は出荷しているルールに書かれていたのに、エンジンが読んでいなかった
// （2026-11-24）。「失敗 6 回→成功」のルールが失敗 1 回→成功で鳴り得た。試験は
// **出荷しているルール本文**（rulepacks/core.json）をそのまま読む —— 本文の写しで
// 試すと、出荷物の指定が変わっても緑のまま残る。

func shippedRule(t *testing.T, name string) *DetectionRule {
	t.Skip("公開版は rulepacks/core.json を同梱しない（読むルールが無い）")
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "rulepacks", "core.json"))
	if err != nil {
		t.Fatalf("rulepacks/core.json を読めません: %v", err)
	}
	var pack struct {
		Rules []struct {
			Name    string `json:"name"`
			Content string `json:"content"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(raw, &pack); err != nil {
		t.Fatal(err)
	}
	for _, r := range pack.Rules {
		if r.Name == name {
			return &DetectionRule{ID: "shipped", Name: r.Name, Type: "behavioral", Enabled: true, Severity: 8, Content: r.Content}
		}
	}
	t.Fatalf("rulepacks/core.json に %q がありません", name)
	return nil
}

// feedStaged は first を n 件、続けて last を 1 件流し、どこかで鳴ったかを返す
// （10 秒おき。どのルールの窓にも収まる）。
func feedStaged(t *testing.T, rule *DetectionRule, first map[string]any, n int, last map[string]any) bool {
	t.Helper()
	se := NewSequenceEngine()
	se.LoadRules([]*DetectionRule{rule})
	if len(se.rules) != 1 || se.Malformed() != 0 {
		t.Fatalf("%q を読み込めませんでした（%d 本、解釈できない %d 本）", rule.Name, len(se.rules), se.Malformed())
	}
	now := time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC)
	fired := false
	observe := func(evt map[string]any) {
		et, _ := evt["type"].(string)
		fired = fired || len(se.observeAt("host-1", et, evt, now)) > 0
		now = now.Add(10 * time.Second)
	}
	for range n {
		observe(first)
	}
	observe(last)
	return fired
}

func TestShippedStagedRulesHonourStageCount(t *testing.T) {
	auth := func(action string) map[string]any {
		return map[string]any{"type": "auth", "agent_id": "host-1", "action": action,
			"source_ip": "203.0.113.9", "username": "alice"}
	}
	proc := func(cmd string) map[string]any {
		return map[string]any{"type": "process", "agent_id": "host-1", "commandLine": cmd}
	}
	for _, tc := range []struct {
		name        string
		first, last map[string]any
		count       int
	}{
		{"ブルートフォース成功（認証失敗多発→ログイン成功）", auth("failed"), auth("login"), 6},
		{"認証失敗多発→権限昇格キルチェーン", auth("failed"), auth("privilege"), 5},
		{"探索バースト→横展開キルチェーン", proc("whoami"), proc("psexec \\\\host cmd"), 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rule := shippedRule(t, tc.name)
			if feedStaged(t, rule, tc.first, tc.count-1, tc.last) {
				t.Errorf("第 1 段階が %d 件（指定 %d 件に 1 足りない）で鳴りました。stage_1_count が効いていません", tc.count-1, tc.count)
			}
			if feedStaged(t, rule, tc.first, 1, tc.last) {
				t.Error("第 1 段階 1 件で鳴りました（以前の誤り: パスワードを 1 回間違えてログインしただけで鳴る）")
			}
			if !feedStaged(t, rule, tc.first, tc.count, tc.last) {
				t.Errorf("第 1 段階が指定どおり %d 件あるのに鳴りません", tc.count)
			}
		})
	}
}

// 順不同の段階付きルールでも、各段階がその件数を満たすまで鳴らない。
func TestUnorderedStagesHonourStageCount(t *testing.T) {
	rule := behavioralRule("unordered", `
window: 600s
stages: 2
event_type: auth
field: action
stage_1: failed
stage_1_count: 3
stage_2: login
`)
	ev := func(a string) map[string]any {
		return map[string]any{"type": "auth", "agent_id": "host-1", "action": a}
	}
	if feedStaged(t, rule, ev("failed"), 2, ev("login")) {
		t.Error("順不同: 第 1 段階 2 件（指定 3 件）で鳴りました")
	}
	if !feedStaged(t, rule, ev("failed"), 3, ev("login")) {
		t.Error("順不同: 第 1 段階 3 件で鳴りません")
	}
}

// 読めない件数は黙って 1 にしない。ルールごと「解釈できない」として数える。
func TestInvalidStageCountIsMalformed(t *testing.T) {
	for _, bad := range []string{"six", "0", "-2"} {
		se := NewSequenceEngine()
		se.LoadRules([]*DetectionRule{behavioralRule("bad", `
window: 600s
stages: 2
ordered: true
event_type: auth
field: action
stage_1: failed
stage_1_count: `+bad+`
stage_2: login
`)})
		if len(se.rules) != 0 || se.Malformed() != 1 {
			t.Errorf("stage_1_count: %s が %d 本として読まれました（解釈できない %d 本）。1 件扱いで鳴らさないこと",
				bad, len(se.rules), se.Malformed())
		}
	}
}
