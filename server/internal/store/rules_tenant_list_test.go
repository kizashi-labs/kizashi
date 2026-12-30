package store_test

import (
	"context"
	"testing"

	"github.com/edr-platform/server/internal/store"
)

// ListEnabled（server-detect の RuleEngine の読み口）は rules.tenant_id を運ぶこと
// （段階 2）。運ばないと、テナントのルールが共有のルールとして全テナントに当たる。
func TestRuleStoreListEnabledCarriesTenant(t *testing.T) {
	db := covTestDB(t)
	ctx := context.Background()
	pool := db.Pool()

	tenant := uuidNewStr()
	if _, err := pool.Exec(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $3)`,
		tenant, "rules "+tenant[:8], "rl-"+tenant[:8]); err != nil {
		t.Fatalf("テナントを作れません: %v", err)
	}
	sharedID, tenantID := uuidNewStr(), uuidNewStr()
	for _, r := range []struct {
		id     string
		tenant any
	}{{sharedID, nil}, {tenantID, tenant}} {
		if _, err := pool.Exec(ctx,
			`INSERT INTO rules (id, name, type, severity, content, enabled, tenant_id) VALUES ($1, $2, 'sigma', 5, 'title: x', true, $3)`,
			r.id, "tenant-list-"+r.id[:8], r.tenant); err != nil {
			t.Fatalf("ルールを作れません: %v", err)
		}
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM rules WHERE id = ANY($1::uuid[])`, []string{sharedID, tenantID})
		_, _ = pool.Exec(context.Background(), `DELETE FROM tenants WHERE id = $1`, tenant)
	})

	rows, err := store.NewRuleStore(db).ListEnabled(ctx)
	if err != nil {
		t.Fatalf("ListEnabled: %v", err)
	}
	found := 0
	for _, r := range rows {
		switch r.ID {
		case sharedID:
			found++
			if r.TenantID != nil {
				t.Errorf("共有のルールの TenantID = %q, want nil", *r.TenantID)
			}
		case tenantID:
			found++
			if r.TenantID == nil || *r.TenantID != tenant {
				t.Errorf("テナントのルールの TenantID = %v, want %s", r.TenantID, tenant)
			}
		}
	}
	if found != 2 {
		t.Fatalf("作った 2 本のうち %d 本しか返りません", found)
	}
}
