package scheduler

import (
	"context"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/store/dbtest"
)

func metricsCollectorPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping DB integration tests")
	}
	pool, err := dbtest.NewSystemPool(context.Background(), dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// 毎時の集計は、テナントごとに数えてテナントの行として書くこと（migration 537）。
// 以前は全テナントの合計を 1 行で書いていて、/admin/security-metrics はそれを絞らずに
// 返していたので、どのテナントの画面にも他社を含む全体の数字が出ていた。
func TestSecurityMetricsCollectorWritesOneRowPerTenant(t *testing.T) {
	pool := metricsCollectorPool(t)
	ctx := context.Background()

	small, big := uuid.NewString(), uuid.NewString()
	for _, tn := range []string{small, big} {
		if _, err := pool.Exec(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $3)`,
			tn, "smc "+tn[:8], "smc-"+tn[:8]); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, q := range []string{
			`DELETE FROM security_metrics_history WHERE tenant_id IN ($1, $2)`,
			`DELETE FROM alerts WHERE tenant_id IN ($1, $2)`,
			`DELETE FROM incidents WHERE tenant_id IN ($1, $2)`,
			`DELETE FROM agents WHERE tenant_id IN ($1, $2)`,
			`DELETE FROM tenants WHERE id IN ($1, $2)`,
		} {
			_, _ = pool.Exec(context.Background(), q, small, big)
		}
	})

	// small: 端末 1・アラート 1。big: 端末 3・アラート 4（うち重大 2）・インシデント 1。
	seed := func(tenant string, agents, alerts, critical, incidents int) {
		var agentID string
		for i := 0; i < agents; i++ {
			agentID = uuid.NewString()
			if _, err := pool.Exec(ctx,
				`INSERT INTO agents (id, hostname, os_type, status, last_seen, tenant_id)
				 VALUES ($1, $2, 'linux', 'online', NOW(), $3)`, agentID, "smc-"+agentID[:8], tenant); err != nil {
				t.Fatal(err)
			}
		}
		for i := 0; i < alerts; i++ {
			sev := 5
			if i < critical {
				sev = 9
			}
			if _, err := pool.Exec(ctx,
				`INSERT INTO alerts (agent_id, severity, title, description, status, tenant_id)
				 VALUES ($1, $2, 'smc', 'd', 'open', $3)`, agentID, sev, tenant); err != nil {
				t.Fatal(err)
			}
		}
		for i := 0; i < incidents; i++ {
			if _, err := pool.Exec(ctx,
				`INSERT INTO incidents (title, severity, status, tenant_id) VALUES ('smc', 7, 'open', $1)`, tenant); err != nil {
				t.Fatal(err)
			}
		}
	}
	seed(small, 1, 1, 0, 0)
	seed(big, 3, 4, 2, 1)

	NewSecurityMetricsCollector(pool, 0).runOnce(ctx)

	want := map[string]map[string]float64{
		small: {"total_agents": 1, "online_agents": 1, "open_alerts": 1, "alert_count": 1, "critical_alerts": 0, "open_incidents": 0},
		big:   {"total_agents": 3, "online_agents": 3, "open_alerts": 4, "alert_count": 4, "critical_alerts": 2, "open_incidents": 1},
	}
	for tenant, metrics := range want {
		for name, v := range metrics {
			var n int
			var got float64
			if err := pool.QueryRow(ctx, `
				SELECT COUNT(*), COALESCE(MAX(metric_value), -1)::float8 FROM security_metrics_history
				 WHERE tenant_id = $1 AND metric_name = $2`, tenant, name).Scan(&n, &got); err != nil {
				t.Fatal(err)
			}
			if n != 1 {
				t.Errorf("テナント %s の %s が %d 行（want 1）", tenant[:8], name, n)
			}
			if got != v {
				t.Errorf("テナント %s の %s = %v（want %v）", tenant[:8], name, got, v)
			}
		}
	}
}
