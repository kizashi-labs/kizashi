package scheduler

import (
	"context"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/store"
)

// 定期配信の集計が予定のテナントの行だけで作られること（migration 545）。
// 以前はどの集計にもテナントの条件が無く、他社のアラートが宛先へ送られていた。
func TestScheduledReportOnlyCountsItsTenant(t *testing.T) {
	pool := recipientsPool(t)
	ctx := context.Background()
	const tenantA = "00000000-0000-0000-0000-000000000001"
	const tenantB = "5c4e0a1e-0000-4000-8000-0000000000c6"
	if _, err := pool.Exec(ctx,
		`INSERT INTO tenants (id, name, slug) VALUES ($1, 'rs-sched-other', 'rs-sched-other') ON CONFLICT (id) DO NOTHING`, tenantB); err != nil {
		t.Fatalf("seed tenant: %v", err)
	}
	const title = "rs-tenant-probe-only-in-B"
	if _, err := pool.Exec(ctx,
		`INSERT INTO alerts (title, description, severity, status, source, tenant_id)
		 VALUES ($1, 'probe', 3, 'open', 'test', $2::uuid)`, title, tenantB); err != nil {
		t.Fatalf("seed alert: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM alerts WHERE title = $1`, title)
		_, _ = pool.Exec(context.Background(), `DELETE FROM tenants WHERE id = $1`, tenantB)
	})

	s := NewReportScheduler(nil, pool)
	gen := func(tid string) (string, error) {
		return s.generateReport(ctx, &store.ReportSchedule{ID: "probe", Name: "probe", ReportType: "daily_summary", Frequency: "daily", TenantID: tid})
	}
	bodyB, err := gen(tenantB)
	if err != nil {
		t.Fatalf("B: %v", err)
	}
	if !strings.Contains(bodyB, title) {
		t.Fatalf("自テナントのアラートが集計に入っていません:\n%s", bodyB)
	}
	bodyA, err := gen(tenantA)
	if err != nil {
		t.Fatalf("A: %v", err)
	}
	if strings.Contains(bodyA, title) {
		t.Fatalf("別テナントのアラートが集計に入っています:\n%s", bodyA)
	}
	if _, err := gen(""); err == nil {
		t.Fatal("テナント無しの予定から報告を作りました")
	}
}
