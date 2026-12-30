package notification

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/store"
)

// WebhookNotifier は、イベントと同じテナントの送信先にだけ送ること（migration 499）。
// 以前は件名が合う有効な送信先全部へ、全テナントのアラートと端末のオフラインを送っていた。
func TestWebhookTargetsOnlyReceiveTheirTenantsEvents(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping DB integration tests")
	}
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)
	ctx := context.Background()

	var hitsA, hitsB int32
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { atomic.AddInt32(&hitsA, 1) }))
	defer a.Close()
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { atomic.AddInt32(&hitsB, 1) }))
	defer b.Close()

	tenantA, tenantB := uuid.NewString(), uuid.NewString()
	for _, tn := range []string{tenantA, tenantB} {
		if _, err := pool.Exec(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $3)`,
			tn, "wt "+tn[:8], "wt-"+tn[:8]); err != nil {
			t.Fatalf("テナントを作れません: %v", err)
		}
	}
	for _, w := range []struct{ url, tenant string }{{a.URL, tenantA}, {b.URL, tenantB}} {
		if _, err := pool.Exec(ctx,
			`INSERT INTO webhook_targets (name, url, events, enabled, tenant_id)
			 VALUES ('wt', $1, ARRAY['alert.any'], true, $2)`, w.url, w.tenant); err != nil {
			t.Fatalf("送信先を作れません: %v", err)
		}
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, `DELETE FROM webhook_targets WHERE tenant_id IN ($1, $2)`, tenantA, tenantB)
		_, _ = pool.Exec(ctx, `DELETE FROM tenants WHERE id IN ($1, $2)`, tenantA, tenantB)
	})

	n := NewWebhookNotifier(store.NewWebhookStore(pool), nil)
	n.dispatch(ctx, "alert.any", []byte(`{"title":"x"}`), tenantA)

	deadline := time.Now().Add(5 * time.Second)
	for atomic.LoadInt32(&hitsA) == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	if atomic.LoadInt32(&hitsA) != 1 {
		t.Errorf("イベントのテナントの送信先に届いていません（%d 件）", hitsA)
	}
	if atomic.LoadInt32(&hitsB) != 0 {
		t.Errorf("他テナントの送信先に届いています（%d 件）", hitsB)
	}
}
