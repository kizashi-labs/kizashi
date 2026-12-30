package store

import (
	"context"
	"testing"

	"github.com/google/uuid"
)

// migration 564（段階 1）: IOC をテナントごとに持てること。
//
//   - 一意は (tenant_id, type, value) で NULL 同士も重複 —— 共有の同じ値は 1 行、
//     テナントは共有と同じ値を自分の行として持てる
//   - `ON CONFLICT (tenant_id, type, value)` がこの索引を拾う（古い (type, value) の
//     制約は無くなる）
//   - RLS は「共有 ∪ 自テナント」。テナント未設定の接続は共有だけ。名乗り（'system'）は全部
func TestIOCEntriesAreTenantScoped(t *testing.T) {
	pool := rlsPool(t)
	ctx := context.Background()
	tenantA, tenantB := makeTenant(t, pool), makeTenant(t, pool)
	val := "198.18." + uuid.NewString()[:3]
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM ioc_entries WHERE value = $1`, val) })

	insert := func(tenant any) error {
		_, err := pool.Exec(ctx, `
			INSERT INTO ioc_entries (type, value, severity, tenant_id) VALUES ('ip', $1, 5, $2::uuid)
			ON CONFLICT (tenant_id, type, value) DO UPDATE SET severity = ioc_entries.severity + 1`, val, tenant)
		return err
	}
	for _, tn := range []any{nil, nil, tenantA, tenantA, tenantB} {
		if err := insert(tn); err != nil {
			t.Fatalf("ON CONFLICT (tenant_id, type, value) が使えません: %v", err)
		}
	}
	var shared, aRows, total int
	if err := pool.QueryRow(ctx, `
		SELECT COUNT(*) FILTER (WHERE tenant_id IS NULL), COUNT(*) FILTER (WHERE tenant_id = $2::uuid), COUNT(*)
		  FROM ioc_entries WHERE value = $1`, val, tenantA).Scan(&shared, &aRows, &total); err != nil {
		t.Fatal(err)
	}
	if shared != 1 || aRows != 1 || total != 3 {
		t.Fatalf("共有 %d・A %d・合計 %d 行, want 1・1・3（共有の同じ値は 1 行、テナントは別の行）", shared, aRows, total)
	}

	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `SET ROLE edr_app`); err != nil {
		t.Skipf("edr_app ロールがありません: %v", err)
	}
	defer func() { _, _ = conn.Exec(context.Background(), `RESET ROLE`) }()

	seen := func(setting string) map[string]bool {
		t.Helper()
		if _, err := conn.Exec(ctx, `SELECT set_config('app.tenant_id', $1, false)`, setting); err != nil {
			t.Fatal(err)
		}
		rows, err := conn.Query(ctx, `SELECT COALESCE(tenant_id::text, 'shared') FROM ioc_entries WHERE value = $1`, val)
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
		t.Errorf("テナント A から見える行 = %v, want 共有と A だけ", got)
	}
	if got := seen(""); !got["shared"] || got[tenantA] || got[tenantB] {
		t.Errorf("テナント未設定から見える行 = %v, want 共有だけ", got)
	}
	if got := seen("system"); !got["shared"] || !got[tenantA] || !got[tenantB] {
		t.Errorf("名乗り（system）から見える行 = %v, want 全部", got)
	}
}
