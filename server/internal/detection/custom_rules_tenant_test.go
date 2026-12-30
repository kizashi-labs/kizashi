package detection

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/edr-platform/server/internal/store"
)

// ユーザー定義ルールは、作ったテナントの端末のイベントでだけ発火する（migration 609）。
//
// 072 から custom_alert_rules にテナント列が無く、評価器は有効なルールを全部読んで
// **どの端末のイベントにも当てていた**。A 社の利用者が作ったルールが B 社の端末で
// 鳴り、B 社の画面に A 社の題名の警報が積まれた（技術見直し 2026-12-18 の B10）。
//
// 実 DB で、ルールの行 → LoadFromDB（本物の読み込み）→ 端末のテナントの引き手
// （本物の LookupAgentTenant）→ handleEvent → alerts の行、までを通す。
func TestCustomRuleFiresOnlyForItsOwnTenantsAgents(t *testing.T) {
	pool := customRulesPool(t)
	ctx := context.Background()

	owner, stranger := uuid.NewString(), uuid.NewString()
	for _, tn := range []string{owner, stranger} {
		if _, err := pool.Exec(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $3)`,
			tn, "cr "+tn[:8], "cr-"+tn[:8]); err != nil {
			t.Fatalf("テナントを作れません: %v", err)
		}
	}
	ownerAgent, strangerAgent := uuid.NewString(), uuid.NewString()
	for _, a := range []struct{ id, tenant string }{{ownerAgent, owner}, {strangerAgent, stranger}} {
		if _, err := pool.Exec(ctx, `
			INSERT INTO agents (id, hostname, os_type, status, tenant_id, enrolled_at, updated_at)
			VALUES ($1::uuid, $2, 'windows', 'online', $3::uuid, NOW(), NOW())`,
			a.id, "cr-"+a.id[:8], a.tenant); err != nil {
			t.Fatalf("端末を作れません: %v", err)
		}
	}
	ruleName := "ITestCRTenant-" + owner[:8]
	var ruleID string
	if err := pool.QueryRow(ctx, `
		INSERT INTO custom_alert_rules
		    (name, description, enabled, event_type, conditions,
		     threshold_count, time_window_seconds, severity, alert_title, tenant_id)
		VALUES ($1, 'itest', true, 'process', $2, 1, 300, 7, $3, $4::uuid)
		RETURNING id::text`,
		ruleName, condJSON(t, []CustomRuleCondition{{Field: "command_line", Operator: "contains", Value: "tenant-probe-cmd"}}),
		ruleName+" fired", owner).Scan(&ruleID); err != nil {
		t.Fatalf("ルールを作れません: %v", err)
	}
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = pool.Exec(bg, `DELETE FROM alerts WHERE agent_id IN ($1::uuid, $2::uuid)`, ownerAgent, strangerAgent)
		_, _ = pool.Exec(bg, `DELETE FROM custom_alert_rules WHERE id = $1::uuid`, ruleID)
		_, _ = pool.Exec(bg, `DELETE FROM agents WHERE id IN ($1::uuid, $2::uuid)`, ownerAgent, strangerAgent)
		_, _ = pool.Exec(bg, `DELETE FROM tenants WHERE id IN ($1::uuid, $2::uuid)`, owner, stranger)
	})

	p := NewAlertPipeline(pool, nil)
	p.SetTenantResolver(NewCachedTenantResolver(func(ctx context.Context, agentID string) (string, error) {
		return store.LookupAgentTenant(store.WithSystemAccess(ctx), pool, agentID)
	}, time.Minute))
	if err := p.ReloadCustomRules(ctx); err != nil {
		t.Fatalf("ReloadCustomRules: %v", err)
	}

	// 読み込みでテナントが落ちていないこと（落ちると、下の「鳴らない」が何も言わなくなる）。
	var loadedTenant string
	for _, r := range p.GetCustomRuleEvaluator().rules {
		if r.ID == ruleID {
			loadedTenant = r.TenantID
		}
	}
	if loadedTenant != owner {
		t.Fatalf("読み込んだルールのテナントが %q（want %s）", loadedTenant, owner)
	}

	alertsFor := func(agent string) int {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM alerts WHERE agent_id = $1::uuid AND rule_key = $2`,
			agent, store.AlertRuleKeyForCustom(ruleID)).Scan(&n); err != nil {
			t.Fatalf("警報を数えられません: %v", err)
		}
		return n
	}
	data := processData(7100, 7000, `C:\Windows\System32\cmd.exe`, "cmd.exe /c tenant-probe-cmd")

	// 他テナントの端末: 同じイベントでも鳴らない
	p.handleEvent(ctx, "events."+strangerAgent+".process", wireEnvelope(t, strangerAgent, uuid.NewString(), time.Now(), data))
	if n := alertsFor(strangerAgent); n != 0 {
		t.Fatalf("他テナントの端末で、別のテナントのルールが %d 件発火しました（want 0）", n)
	}

	// 持ち主のテナントの端末: 鳴る（絞りすぎて何も鳴らない、ではないこと）
	p.handleEvent(ctx, "events."+ownerAgent+".process", wireEnvelope(t, ownerAgent, uuid.NewString(), time.Now(), data))
	if n := alertsFor(ownerAgent); n != 1 {
		t.Fatalf("持ち主のテナントの端末でルールの警報が %d 件（want 1）", n)
	}
	var alertTenant string
	if err := pool.QueryRow(ctx, `SELECT tenant_id::text FROM alerts WHERE agent_id = $1::uuid AND rule_key = $2`,
		ownerAgent, store.AlertRuleKeyForCustom(ruleID)).Scan(&alertTenant); err != nil || alertTenant != owner {
		t.Fatalf("警報のテナントが %q（want %s）: %v", alertTenant, owner, err)
	}
}

// 端末のテナントが引けない（引き手が無い・端末が無い）イベントには、どのルールも当てない。
// 空を「全部」に倒すと、修正前と同じく他社のルールが鳴る。
func TestCustomRuleNeedsTheAgentsTenant(t *testing.T) {
	r := ruleWith(t, "f", "eq", "v")
	e := evaluatorWith(r)
	if n := len(e.EvaluateEventForTenant(map[string]interface{}{"f": "v"}, "")); n != 0 {
		t.Errorf("テナントが空のイベントで %d 件発火しました（want 0）", n)
	}
	if n := len(e.EvaluateEventForTenant(map[string]interface{}{"f": "v"}, "22222222-2222-2222-2222-222222222222")); n != 0 {
		t.Errorf("別のテナントのイベントで %d 件発火しました（want 0）", n)
	}
	if n := len(e.EvaluateEventForTenant(map[string]interface{}{"f": "v"}, testCustomTenant)); n != 1 {
		t.Errorf("持ち主のテナントのイベントで %d 件（want 1）", n)
	}

	// 引き手の無いパイプラインは、ルールがあっても当てない
	p := NewAlertPipeline(nil, nil)
	if got, err := p.customTenant(context.Background(), map[string]interface{}{"agent_id": uuid.NewString()}); got != "" || err != nil {
		t.Errorf("引き手が無いのにテナント %q を返しました (err=%v)", got, err)
	}
}
