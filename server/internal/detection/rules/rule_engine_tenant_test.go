package rules

import (
	"context"
	"testing"
)

// テナントのルール（段階 2。docs/design/テナントごとの検知ルールとIOC設計.md）は、
// そのテナントの端末のイベントにだけ当たること。共有のルール（TenantID ""）は全テナント。
func TestRuleEngine_TenantRulesApplyOnlyToTheirTenant(t *testing.T) {
	const content = `
title: tenant scoped
level: high
detection:
  selection:
    Image|endswith: \evil.exe
  condition: selection
`
	shared := sigmaRule("shared", content)
	mine := sigmaRule("tenant-a", content)
	mine.TenantID = "aaaaaaaa-0000-0000-0000-000000000001"

	e := NewRuleEngine()
	e.LoadRules([]*DetectionRule{shared, mine})
	if !e.HasTenantRules() {
		t.Fatal("HasTenantRules = false, want true（テナントのルールを 1 本読み込んだ）")
	}

	evt := func() map[string]interface{} {
		return map[string]interface{}{"type": "process", "agent_id": "h", "imagePath": `C:\tmp\evil.exe`}
	}
	for _, tc := range []struct {
		name, tenant string
		wantMine     bool
	}{
		{"持ち主のテナント", mine.TenantID, true},
		{"ほかのテナント", "bbbbbbbb-0000-0000-0000-000000000002", false},
		{"テナント不明", "", false},
	} {
		m, err := e.EvaluateForTenant(context.Background(), evt(), tc.tenant)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if !hasRule(m, "shared") {
			t.Errorf("%s: 共有のルールが当たっていません", tc.name)
		}
		if got := hasRule(m, "tenant-a"); got != tc.wantMine {
			t.Errorf("%s: テナントのルールの一致 = %v, want %v", tc.name, got, tc.wantMine)
		}
	}

	// Evaluate（テナントを渡さない旧来の入口）は共有のルールだけ。
	m, _ := e.Evaluate(context.Background(), evt())
	if hasRule(m, "tenant-a") {
		t.Error("Evaluate がテナントのルールを当てました。テナント不明は共有のルールだけのはず")
	}

	// 読み直しでテナントのルールが消えたら HasTenantRules も戻ること
	// （戻らないと、要らない端末の引き当てが続く）。
	e.LoadRules([]*DetectionRule{shared})
	if e.HasTenantRules() {
		t.Error("共有のルールだけを読み直したのに HasTenantRules = true")
	}
}
