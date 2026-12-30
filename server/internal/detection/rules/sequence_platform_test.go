package rules

import (
	"context"
	"testing"
)

// 「Windows ログイン失敗の繰り返し」の本体（rulepacks/core.json。platform: windows）。
const windowsUserBruteRule = `
window: 120s
threshold: 8
event_type: auth
field: action
value: failed
group_by: username
`

func userAuthFail(platform string) map[string]interface{} {
	e := map[string]interface{}{
		"type": "auth", "agent_id": "host-1", "action": "failed", "username": "edr-p525-h1",
	}
	if platform != "" {
		e["platform"] = platform
	}
	return e
}

func firesAfter(t *testing.T, e *RuleEngine, ev func() map[string]interface{}, n int) bool {
	t.Helper()
	fired := false
	for i := 0; i < n; i++ {
		m, err := e.Evaluate(context.Background(), ev())
		if err != nil {
			t.Fatalf("Evaluate: %v", err)
		}
		fired = fired || hasRule(m, "winbrute")
	}
	return fired
}

func windowsOnlyEngine() *RuleEngine {
	r := behavioralRule("winbrute", windowsUserBruteRule)
	r.Platform = []string{"windows"}
	e := NewRuleEngine()
	e.LoadRules([]*DetectionRule{r})
	return e
}

// 時間窓の規則（SequenceEngine）も、イベント単位の規則と同じく OS で絞ること。
//
// 実測 (2026-12-02, 検証 EC2): Linux の ssh 失敗（存在しないユーザーで 10 回）に
// `platform: windows` の「Windows ログイン失敗の繰り返し」が付いた。イベント単位の
// 評価は platformMatchesEvent で絞っていたが、時間窓の規則はそこを通っていなかった。
func TestSequenceRulesAreScopedByPlatform(t *testing.T) {
	t.Run("Linux のイベントでは Windows の規則が鳴らない", func(t *testing.T) {
		if firesAfter(t, windowsOnlyEngine(), func() map[string]interface{} { return userAuthFail("linux") }, 10) {
			t.Error("platform: windows の時間窓の規則が Linux の認証失敗で鳴りました")
		}
	})
	t.Run("Windows のイベントでは従来どおり鳴る", func(t *testing.T) {
		if !firesAfter(t, windowsOnlyEngine(), func() map[string]interface{} { return userAuthFail("windows") }, 10) {
			t.Error("Windows の認証失敗で Windows の規則が鳴りません（絞り込みが広すぎる）")
		}
	})
	t.Run("OS の分からないイベントは絞らない（fail-open）", func(t *testing.T) {
		if !firesAfter(t, windowsOnlyEngine(), func() map[string]interface{} { return userAuthFail("") }, 10) {
			t.Error("OS の分からないイベントで規則が鳴りません。分からないものは絞らない約束です")
		}
	})
	t.Run("SetPlatformGate(false) で絞り込みを切れる", func(t *testing.T) {
		e := windowsOnlyEngine()
		e.SetPlatformGate(false)
		if !firesAfter(t, e, func() map[string]interface{} { return userAuthFail("linux") }, 10) {
			t.Error("運用者が OS の絞り込みを切っても、時間窓の規則が絞られたままです")
		}
	})
}
