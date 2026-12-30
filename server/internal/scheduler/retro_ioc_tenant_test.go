package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// テナントの IOC の遡り探索（段階 1、migration 564）。テナント A が足した IOC は、
// テナント A の過去イベントにだけ当たり、同じ値を持つテナント B のイベントには当たらない。
// 共有の IOC は今までどおり全テナントのイベントに当たる。
func TestRetroHuntOfTenantIOCsStaysInsideTheTenant(t *testing.T) {
	pool := retroPool(t)
	ctx := context.Background()

	newTenantAgent := func() (tenant, agent string) {
		tenant = uuid.NewString()
		if _, err := pool.Exec(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $3)`,
			tenant, "retro "+tenant[:8], "retro-"+tenant[:8]); err != nil {
			t.Fatal(err)
		}
		if err := pool.QueryRow(ctx, `
			INSERT INTO agents (hostname, os_type, agent_version, status, tenant_id)
			VALUES ('retro-tenant', 'linux', '1.0.0', 'online', $1) RETURNING id::text`, tenant).Scan(&agent); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			bg := context.Background()
			_, _ = pool.Exec(bg, `DELETE FROM alerts WHERE agent_id = $1::uuid`, agent)
			_, _ = pool.Exec(bg, `DELETE FROM events WHERE agent_id = $1::uuid`, agent)
			_, _ = pool.Exec(bg, `DELETE FROM agents WHERE id = $1::uuid`, agent)
			_, _ = pool.Exec(bg, `DELETE FROM tenants WHERE id = $1`, tenant)
		})
		return tenant, agent
	}
	tenantA, agentA := newTenantAgent()
	tenantB, agentB := newTenantAgent()

	seed := func(agent, tenant, raw string) {
		if _, err := pool.Exec(ctx, `
			INSERT INTO events (time, agent_id, event_type, raw_data, tenant_id)
			VALUES (NOW() - INTERVAL '2 days', $1::uuid, 'dns', $2::jsonb, $3::uuid)`, agent, raw, tenant); err != nil {
			t.Fatal(err)
		}
	}
	tag := uuid.NewString()[:8]
	tenantDomain := "tenant-" + tag + ".example"
	sharedDomain := "shared-" + tag + ".example"
	for _, ev := range []struct{ agent, tenant string }{{agentA, tenantA}, {agentB, tenantB}} {
		seed(ev.agent, ev.tenant, `{"query":"`+tenantDomain+`"}`)
		seed(ev.agent, ev.tenant, `{"query":"`+sharedDomain+`"}`)
	}

	// 新しい IOC。テナント A の 1 件と共有の 1 件。**first_seen は書かない** —— 手入力・
	// 一括取り込み（IOCStore.Insert / BulkInsert）と同じ形で、created_at で拾われること。
	insertIOC := func(value string, tenant any) {
		if _, err := pool.Exec(ctx, `
			INSERT INTO ioc_entries (type, value, severity, is_active, tenant_id)
			VALUES ('domain', $1, 6, TRUE, $2::uuid)`, value, tenant); err != nil {
			t.Fatal(err)
		}
	}
	insertIOC(tenantDomain, tenantA)
	insertIOC(sharedDomain, nil)
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM ioc_entries WHERE value = ANY($1)`, []string{tenantDomain, sharedDomain})
	})

	h := NewRetroIOCHunter(pool, nil, 30, time.Hour)
	ips, domains, hashes, complete := h.loadNewIOCs(ctx, iocsAfter(time.Now().Add(-time.Hour)))
	if !complete {
		t.Fatal("IOC を読み切れませんでした")
	}
	if _, ok := domains[tenantDomain]; ok {
		t.Fatal("テナント A の IOC が共有の組に入っています（全テナントのイベントに当たる）")
	}
	if set := h.byTenant[tenantA]; set == nil || set.domains[tenantDomain] == 0 {
		t.Fatalf("テナント A の IOC がテナント A の組にありません: %+v", h.byTenant[tenantA])
	}
	_, _ = ips, hashes

	scan := func(tenant string, iocs iocMeta) {
		if _, ok := h.huntFieldInTenant(ctx, tenant, "dns", "query", true, iocs, ipDomainThreat(iocs)); !ok {
			t.Fatalf("遡り探索が未完了です（tenant=%q）", tenant)
		}
	}
	scan(tenantA, h.byTenant[tenantA].domains)
	scan("", iocMeta{sharedDomain: 6})

	count := func(agent, value string) int {
		var n int
		if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM alerts WHERE agent_id = $1::uuid AND description LIKE '%' || $2 || '%'`,
			agent, value).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(agentA, tenantDomain); n != 1 {
		t.Errorf("テナント A のイベントへの遡りアラート = %d, want 1", n)
	}
	if n := count(agentB, tenantDomain); n != 0 {
		t.Errorf("テナント A の IOC がテナント B のイベントに当たりました（%d 件）", n)
	}
	for _, agent := range []string{agentA, agentB} {
		if n := count(agent, sharedDomain); n != 1 {
			t.Errorf("共有の IOC の遡りアラート（%s）= %d, want 1", agent[:8], n)
		}
	}
}

// tenant_id が NULL の古いイベント（migration 468 より前）は既定テナントのもの（events
// ビュー、migration 469 と同じ読み替え）。既定テナントの IOC の遡り探索はそれにも当たる
// （Codex の指摘、#2105）。
func TestRetroHuntOfDefaultTenantIOCsCoversLegacyNullTenantEvents(t *testing.T) {
	pool := retroPool(t)
	ctx := context.Background()
	const defaultTenant = "00000000-0000-0000-0000-000000000001"
	var agent string
	if err := pool.QueryRow(ctx, `
		INSERT INTO agents (hostname, os_type, agent_version, status, tenant_id)
		VALUES ('retro-legacy', 'linux', '1.0.0', 'online', $1) RETURNING id::text`, defaultTenant).Scan(&agent); err != nil {
		t.Fatal(err)
	}
	domain := "legacy-" + uuid.NewString()[:8] + ".example"
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = pool.Exec(bg, `DELETE FROM alerts WHERE agent_id = $1::uuid`, agent)
		_, _ = pool.Exec(bg, `DELETE FROM events WHERE agent_id = $1::uuid`, agent)
		_, _ = pool.Exec(bg, `DELETE FROM agents WHERE id = $1::uuid`, agent)
	})
	if _, err := pool.Exec(ctx, `
		INSERT INTO events (time, agent_id, event_type, raw_data, tenant_id)
		VALUES (NOW() - INTERVAL '2 days', $1::uuid, 'dns', $2::jsonb, NULL)`, agent, `{"query":"`+domain+`"}`); err != nil {
		t.Fatal(err)
	}
	h := NewRetroIOCHunter(pool, nil, 30, time.Hour)
	iocs := iocMeta{domain: 6}
	n, ok := h.huntFieldInTenant(ctx, defaultTenant, "dns", "query", true, iocs, ipDomainThreat(iocs))
	if !ok {
		t.Fatal("遡り探索が未完了です")
	}
	if n != 1 {
		t.Fatalf("tenant_id が NULL の古いイベントへの遡りアラート = %d, want 1（既定テナントのイベントとして当てる）", n)
	}
}
