package correlation

import (
	"context"
	"testing"

	"github.com/google/uuid"
)

// **相関はテナントをまたいで束ねない**（段階 0。docs/design/テナントごとの検知ルールとIOC設計.md）。
//
// 以前は窓もインシデントも「ルールごとに 1 つ」で、テナント A の端末のアラートと
// テナント B の端末のアラートが同じ窓に入り、同じインシデントにぶら下がった。
// インシデントは 1 つのテナントにしか入らないので、もう一方のテナントのアラートが
// 他人のインシデントの中に見える。
func TestCorrelationDoesNotMixTenants(t *testing.T) {
	e := engineForTest()
	rule := makeRule("r-tenant", []string{"process"}, nil) // MinEvents 2
	e.AddRule(rule)
	ctx := context.Background()

	// テナント A と B に 1 件ずつ。混ぜればこの時点で 2 件そろってインシデントになる。
	if inc := e.processAlert(ctx, "tenant-a", "a1", "agent-a", "process", "", 8, nil); inc != nil {
		t.Fatalf("1 件目でインシデントができました: %+v", inc)
	}
	if inc := e.processAlert(ctx, "tenant-b", "b1", "agent-b", "process", "", 8, nil); inc != nil {
		t.Fatalf("テナントの違う 2 件を 1 つの窓で束ねました（tenant=%q, alerts=%v）", inc.TenantID, inc.AlertIDs)
	}

	// 各テナントで 2 件目が来たら、それぞれのテナントのインシデントになる。
	incA := e.processAlert(ctx, "tenant-a", "a2", "agent-a", "process", "", 8, nil)
	if incA == nil || incA.TenantID != "tenant-a" {
		t.Fatalf("テナント A のインシデント = %+v, want tenant-a", incA)
	}
	incB := e.processAlert(ctx, "tenant-b", "b2", "agent-b", "process", "", 8, nil)
	if incB == nil || incB.TenantID != "tenant-b" {
		t.Fatalf("テナント B のインシデント = %+v, want tenant-b（A の開いたインシデントに足してはいけない）", incB)
	}
	for _, id := range incA.AlertIDs {
		if id == "b1" || id == "b2" {
			t.Errorf("テナント A のインシデントに B のアラート %s が入っています: %v", id, incA.AlertIDs)
		}
	}

	// 開いているインシデントへの追記も、同じテナントのものにだけ。
	e.processAlert(ctx, "tenant-b", "b3", "agent-b", "process", "", 8, nil)
	for _, id := range incA.AlertIDs {
		if id == "b3" {
			t.Errorf("B の 3 件目が A のインシデントに追記されました: %v", incA.AlertIDs)
		}
	}
	if !contains(incB.AlertIDs, "b3") {
		t.Errorf("B の 3 件目が B のインシデントに入っていません: %v", incB.AlertIDs)
	}
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// DB に書いたインシデントの tenant_id が、束ねた端末のテナントになること。
// ProcessAlert（公開の入口）が agents の行からテナントを引くところまで通す。
func TestCorrelatedIncidentLandsInAgentTenant(t *testing.T) {
	pool := linkPool(t)
	ctx := context.Background()

	tenant := uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $3)`,
		tenant, "corr "+tenant[:8], "corr-"+tenant[:8]); err != nil {
		t.Fatalf("テナントを作れません: %v", err)
	}
	agent := uuid.NewString()
	if _, err := pool.Exec(ctx,
		`INSERT INTO agents (id, hostname, os_type, status, tenant_id) VALUES ($1, $2, 'linux', 'online', $3)`,
		agent, "corr-"+agent[:8], tenant); err != nil {
		t.Fatalf("端末を作れません: %v", err)
	}
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = pool.Exec(bg, `DELETE FROM incidents WHERE tenant_id = $1`, tenant)
		_, _ = pool.Exec(bg, `DELETE FROM agents WHERE id = $1`, agent)
		_, _ = pool.Exec(bg, `DELETE FROM tenants WHERE id = $1`, tenant)
	})

	e := NewEngine(pool)
	e.AddRule(makeRule("r-db-tenant-"+tenant[:8], []string{"process"}, nil))

	e.ProcessAlert(ctx, uuid.NewString(), agent, "process", "", 8, nil)
	inc := e.ProcessAlert(ctx, uuid.NewString(), agent, "process", "", 8, nil)
	if inc == nil {
		t.Fatal("2 件でインシデントができませんでした")
	}
	if inc.TenantID != tenant {
		t.Fatalf("インシデントのテナント = %q, want 端末のテナント %q", inc.TenantID, tenant)
	}
	// 書き込みは goroutine なので、ここでは同じ関数を直に呼んで行を確かめる。
	e.persistIncident(ctx, inc)
	var got string
	if err := pool.QueryRow(ctx, `SELECT tenant_id::text FROM incidents WHERE id = $1::uuid`, inc.ID).Scan(&got); err != nil {
		t.Fatalf("インシデントの行を読めません: %v", err)
	}
	if got != tenant {
		t.Errorf("incidents.tenant_id = %s, want %s（既定テナントに落ちています）", got, tenant)
	}
}
