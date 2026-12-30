package store

import (
	"context"
	"testing"

	"github.com/google/uuid"
)

// migration 568（段階 2 の残り）: rules の RLS は「共有 ∪ 自テナント」。テナント未設定の
// 接続は共有だけ、名乗り（'system'）は全部。テナントは自テナントの行と共有の行にしか
// 書けない（ほかのテナントの行は見えないので、更新しても 0 行）。
func TestRulesAreTenantScopedByRLS(t *testing.T) {
	pool := rlsPool(t)
	ctx := context.Background()
	tenantA, tenantB := makeTenant(t, pool), makeTenant(t, pool)
	tag := "rls-rule-" + uuid.NewString()[:8]
	ids := map[string]string{}
	for label, owner := range map[string]any{"shared": nil, tenantA: tenantA, tenantB: tenantB} {
		id := uuid.NewString()
		ids[label] = id
		if _, err := pool.Exec(ctx,
			`INSERT INTO rules (id, name, type, severity, content, enabled, tenant_id) VALUES ($1, $2, 'sigma', 5, 'title: x', true, $3::uuid)`,
			id, tag, owner); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM rules WHERE name = $1`, tag) })

	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `SET ROLE edr_app`); err != nil {
		t.Skipf("edr_app ロールがありません: %v", err)
	}
	defer func() { _, _ = conn.Exec(context.Background(), `RESET ROLE`) }()

	as := func(setting string) {
		t.Helper()
		if _, err := conn.Exec(ctx, `SELECT set_config('app.tenant_id', $1, false)`, setting); err != nil {
			t.Fatal(err)
		}
	}
	seen := func(setting string) map[string]bool {
		t.Helper()
		as(setting)
		rows, err := conn.Query(ctx, `SELECT COALESCE(tenant_id::text, 'shared') FROM rules WHERE name = $1`, tag)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[string]bool{}
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			out[s] = true
		}
		return out
	}
	if got := seen(tenantA); !got["shared"] || !got[tenantA] || got[tenantB] {
		t.Errorf("テナント A から見えるルール = %v, want 共有と A だけ", got)
	}
	if got := seen(""); !got["shared"] || got[tenantA] || got[tenantB] {
		t.Errorf("テナント未設定から見えるルール = %v, want 共有だけ（抜け道ではない）", got)
	}
	if got := seen("system"); !got["shared"] || !got[tenantA] || !got[tenantB] {
		t.Errorf("名乗り（system）から見えるルール = %v, want 全部（検知エンジンが読む）", got)
	}

	// テナント A は B のルールを止められない（見えないので 0 行）。
	as(tenantA)
	tag2, err := conn.Exec(ctx, `UPDATE rules SET enabled = false WHERE id = $1`, ids[tenantB])
	if err != nil {
		t.Fatal(err)
	}
	if tag2.RowsAffected() != 0 {
		t.Errorf("テナント A が B のルールを %d 行更新しました", tag2.RowsAffected())
	}
	// テナント A は B のルールとして書けない（WITH CHECK）。
	if _, err := conn.Exec(ctx,
		`INSERT INTO rules (name, type, severity, content, enabled, tenant_id) VALUES ($1, 'sigma', 5, 'title: x', true, $2::uuid)`,
		tag, tenantB); err == nil {
		t.Error("テナント A が B のルールを作れました")
	}
}
