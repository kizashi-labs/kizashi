package rules

import (
	"context"
	"testing"
)

// テナントのシーケンスルール（段階 2 の最後の残り）。テナントのルールは、そのテナントの
// イベントだけで数える。group_by が source_ip のように端末以外の項目だと、同じ送信元を
// 持つほかのテナントのイベントまで同じ組に入り、ほかのテナントの動きで鳴ってしまう。
// 共有のルールは今までどおり全テナントのイベントで数える。
func TestSequenceRulesOfATenantCountOnlyThatTenantsEvents(t *testing.T) {
	const tenantA, tenantB = "aaaaaaaa-0000-0000-0000-000000000001", "bbbbbbbb-0000-0000-0000-000000000002"
	const ip = "203.0.113.9"
	// 同じ送信元から 30 秒以内に 4 回失敗したら鳴る（件数で数える形。端末ではなく
	// 送信元でまとめるので、テナントを見ないと別テナントの失敗が混ざる）。
	const sourceThreshold = `
window: 30s
threshold: 4
event_type: auth
field: action
value: failed
group_by: source_ip`

	run := func(t *testing.T, tenants []string, finalTenant string, rule *DetectionRule) bool {
		t.Helper()
		e := NewRuleEngine()
		e.LoadRules([]*DetectionRule{rule})
		fired := false
		for _, tn := range append(tenants, finalTenant) {
			m, err := e.EvaluateForTenant(context.Background(), authEvent("failed", ip), tn)
			if err != nil {
				t.Fatal(err)
			}
			fired = fired || hasRule(m, rule.ID)
		}
		return fired
	}
	// 最後の 1 件（finalTenant）を足して 4 件。
	three := func(tn string) []string { return []string{tn, tn, tn} }
	mixed := []string{tenantA, tenantB, tenantB} // A は最後の 1 件と合わせて 2 件だけ

	tenantRule := func() *DetectionRule {
		r := behavioralRule("bf-a", sourceThreshold)
		r.TenantID = tenantA
		return r
	}

	t.Run("テナントのルールは自テナントの連鎖で鳴る", func(t *testing.T) {
		if !run(t, three(tenantA), tenantA, tenantRule()) {
			t.Error("テナント A のルールが A の連鎖で鳴りません（テナントのシーケンスルールが読まれていません）")
		}
	})
	t.Run("ほかのテナントのイベントは数えない", func(t *testing.T) {
		if run(t, mixed, tenantA, tenantRule()) {
			t.Error("テナント B の失敗が A のルールの件数に入りました（同じ送信元 IP で組が混ざっています）")
		}
	})
	t.Run("ほかのテナントの連鎖では鳴らない", func(t *testing.T) {
		if run(t, three(tenantB), tenantB, tenantRule()) {
			t.Error("テナント A のルールが B の連鎖で鳴りました")
		}
	})
	t.Run("テナント不明のイベントは数えない", func(t *testing.T) {
		if run(t, three(""), "", tenantRule()) {
			t.Error("テナント不明のイベントでテナントのルールが鳴りました")
		}
	})
	t.Run("共有のルールは全テナントのイベントで数える（今までどおり）", func(t *testing.T) {
		if !run(t, mixed, tenantA, behavioralRule("bf-shared", sourceThreshold)) {
			t.Error("共有のルールが複数テナントのイベントで数えなくなりました")
		}
	})
}
