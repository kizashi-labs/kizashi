package scheduler

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	detectionrules "github.com/edr-platform/server/internal/detection/rules"
	"github.com/google/uuid"
)

// tenantRecordingEvaluator は、どのイベントをどのテナントで評価したかを控える。
type tenantRecordingEvaluator struct {
	mu   sync.Mutex
	seen map[string]string // marker → tenant
}

func (r *tenantRecordingEvaluator) EvaluateForTenant(_ context.Context, evt interface{}, tenant string) ([]*detectionrules.RuleMatch, error) {
	if m, ok := evt.(map[string]interface{}); ok {
		if marker, ok := m["marker"].(string); ok {
			r.mu.Lock()
			r.seen[marker] = tenant
			r.mu.Unlock()
		}
	}
	return nil, nil
}

// ルールの遡り探索（段階 2）は、過去のイベントを**そのイベントのテナントで**評価する
// こと。テナントを渡さないと、テナントのルールは過去のイベントに一度も当たらない。
// tenant_id が NULL の古い行は、events ビュー（migration 469）と同じく既定テナント。
func TestRetroRuleHuntEvaluatesEachEventInItsTenant(t *testing.T) {
	pool := retroPool(t)
	ctx := context.Background()

	tenant := uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $3)`,
		tenant, "retro rule "+tenant[:8], "rr-"+tenant[:8]); err != nil {
		t.Fatal(err)
	}
	var agent string
	if err := pool.QueryRow(ctx, `
		INSERT INTO agents (hostname, os_type, agent_version, status, tenant_id)
		VALUES ('retro-rule-tenant', 'linux', '1.0.0', 'online', $1) RETURNING id::text`, tenant).Scan(&agent); err != nil {
		t.Fatal(err)
	}
	ruleID := uuid.NewString()
	if _, err := pool.Exec(ctx,
		`INSERT INTO rules (id, name, type, severity, content, enabled, created_at)
		 VALUES ($1, $2, 'sigma', 5, 'title: x', true, NOW() + INTERVAL '1 hour')`, ruleID, "retro-rule-"+ruleID[:8]); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = pool.Exec(bg, `DELETE FROM events WHERE agent_id = $1::uuid`, agent)
		_, _ = pool.Exec(bg, `DELETE FROM rules WHERE id = $1::uuid`, ruleID)
		_, _ = pool.Exec(bg, `DELETE FROM agents WHERE id = $1::uuid`, agent)
		_, _ = pool.Exec(bg, `DELETE FROM tenants WHERE id = $1`, tenant)
	})

	withTenant, legacy := "with-"+tenant[:8], "legacy-"+tenant[:8]
	for _, ev := range []struct {
		marker string
		tenant any
	}{{withTenant, tenant}, {legacy, nil}} {
		raw, _ := json.Marshal(map[string]string{"marker": ev.marker})
		if _, err := pool.Exec(ctx, `
			INSERT INTO events (time, agent_id, event_type, raw_data, tenant_id)
			VALUES (NOW() - INTERVAL '1 minute', $1::uuid, 'process', $2::jsonb, $3::uuid)`, agent, raw, ev.tenant); err != nil {
			t.Fatal(err)
		}
	}

	rec := &tenantRecordingEvaluator{seen: map[string]string{}}
	h := NewRetroRuleHunter(pool, rec, 1, time.Hour)
	if err := h.ensureState(ctx); err != nil {
		t.Fatal(err)
	}
	// 基準時刻は共有の 1 行なので、終わったら戻す（ほかの検査の前提を変えない）。
	var orig time.Time
	if err := pool.QueryRow(ctx, `SELECT last_rule_ts FROM retro_rule_state WHERE id = 1`).Scan(&orig); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `UPDATE retro_rule_state SET last_rule_ts = $1 WHERE id = 1`, orig)
	})
	if _, err := pool.Exec(ctx, `UPDATE retro_rule_state SET last_rule_ts = NOW() WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	h.hunt(ctx)

	if got, ok := rec.seen[withTenant]; !ok || got != tenant {
		t.Errorf("テナントの付いたイベントを評価したテナント = %q (評価=%v), want %q", got, ok, tenant)
	}
	if got, ok := rec.seen[legacy]; !ok || got != "00000000-0000-0000-0000-000000000001" {
		t.Errorf("tenant_id NULL のイベントを評価したテナント = %q (評価=%v), want 既定テナント", got, ok)
	}
}
