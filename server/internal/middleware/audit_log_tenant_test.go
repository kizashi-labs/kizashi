package middleware

import (
	"context"
	"os"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/edr-platform/server/internal/store/dbtest"
)

// HTTP の監査行は、要求のテナントを書き込み時に持つこと（migration 539）。
// 読み手は列だけで判定するので、ここが空だと自テナントの操作が自テナントの
// 監査画面に出ず、運用者にだけ「テナントの分からない行」として見える。

func TestAuditEntryCarriesTheRequestTenant(t *testing.T) {
	tenant := uuid.NewString()
	e, ok := runAudit(t, "POST", "/api/v1/alerts/x/close", "", func(c *gin.Context) {
		c.Set("user_id", "u-1")
		c.Set("tenant_id", tenant)
	})
	if !ok {
		t.Fatal("監査エントリが記録されませんでした")
	}
	if e.TenantID != tenant {
		t.Errorf("TenantID = %q（want %q）", e.TenantID, tenant)
	}
}

func TestAuditRowIsWrittenWithItsTenant(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping DB integration tests")
	}
	ctx := context.Background()
	pool, err := dbtest.NewSystemPool(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)

	tenant, user := uuid.NewString(), uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $3)`,
		tenant, "am "+tenant[:8], "am-"+tenant[:8]); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, email, tenant_id) VALUES ($1, $2, $3)`,
		user, "am-"+user[:8]+"@example.com", tenant); err != nil {
		t.Fatal(err)
	}
	mark := "/am-" + uuid.NewString()[:8]
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = pool.Exec(bg, `DELETE FROM audit_logs WHERE path LIKE $1`, mark+"%")
		_, _ = pool.Exec(bg, `DELETE FROM users WHERE id = $1::uuid`, user)
		_, _ = pool.Exec(bg, `DELETE FROM tenants WHERE id = $1::uuid`, tenant)
	})

	a := &AuditLogger{pool: pool}
	for _, e := range []AuditEntry{
		// 要求がテナントを持っていれば、それを書く（users に居ない主体でも）。
		{UserID: "apikey-" + user[:8], TenantID: tenant, Method: "POST", Path: mark + "/claimed", StatusCode: 200},
		// 持っていなければ（API キーなど）、利用者のテナントを引く。
		{UserID: user, Method: "POST", Path: mark + "/fallback", StatusCode: 200},
		// どちらも分からなければ NULL（運用者にだけ見える）。
		{Method: "POST", Path: mark + "/anonymous", StatusCode: 401},
	} {
		a.log(ctx, e)
	}

	for path, want := range map[string]string{
		mark + "/claimed":   tenant,
		mark + "/fallback":  tenant,
		mark + "/anonymous": "",
	} {
		var got string
		if err := pool.QueryRow(ctx,
			`SELECT COALESCE(tenant_id::text, '') FROM audit_logs WHERE path = $1`, path).Scan(&got); err != nil {
			t.Fatalf("%s の行を読めません: %v", path, err)
		}
		if got != want {
			t.Errorf("%s の tenant_id = %q（want %q）", path, got, want)
		}
	}
}
