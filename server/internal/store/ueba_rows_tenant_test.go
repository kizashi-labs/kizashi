package store

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// UEBARowsForTenant は、UEBA の材料になるアラートのうち要求者のテナントの行だけを
// 返す。/admin/ml/ueba-scores が他社の端末の点数を出さないための条件。
func TestUEBARowsForTenantReturnsOnlyThatTenant(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL が無いので skip します（これは合格ではありません）")
	}
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	ctx := context.Background()

	a, b := uuid.NewString(), uuid.NewString()
	for _, tn := range []string{a, b} {
		if _, err := pool.Exec(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $3)`,
			tn, "ub "+tn[:8], "ub-"+tn[:8]); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		bg := context.Background()
		for _, q := range []string{
			`DELETE FROM alerts WHERE tenant_id IN ($1::uuid, $2::uuid)`,
			`DELETE FROM agents WHERE tenant_id IN ($1::uuid, $2::uuid)`,
			`DELETE FROM tenants WHERE id IN ($1::uuid, $2::uuid)`,
		} {
			_, _ = pool.Exec(bg, q, a, b)
		}
	})

	at := time.Now().Add(-time.Hour)
	agents := map[string]string{}
	for _, tn := range []string{a, b} {
		var id string
		if err := pool.QueryRow(ctx, `
			INSERT INTO agents (hostname, os_type, status, tenant_id) VALUES ($1, 'linux', 'online', $2)
			RETURNING id::text`, "ub-host-"+tn[:8], tn).Scan(&id); err != nil {
			t.Fatal(err)
		}
		agents[tn] = id
		if _, err := pool.Exec(ctx, `
			INSERT INTO alerts (agent_id, severity, title, description, status, created_at, updated_at,
			                    tenant_id, anomaly_source, source)
			VALUES ($1::uuid, 5, 'ub-alert', 'd', 'open', $2, $2, $3, 'ueba', 'sigma')`, id, at, tn); err != nil {
			t.Fatal(err)
		}
	}

	s := &AlertStore{pool: pool}
	rows, err := s.UEBARowsForTenant(ctx, a, at.Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].AgentID != agents[a] {
		t.Errorf("テナント A の行: %+v（A の端末 %s の 1 行だけのはず）", rows, agents[a])
	}

	if _, err := s.UEBARowsForTenant(ctx, "", at.Add(-time.Minute)); err == nil {
		t.Error("テナント無しで行が返った（全テナントの行に戻ってはいけない）")
	}
}
