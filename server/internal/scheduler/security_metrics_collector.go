package scheduler

import (
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/agentstatus"
	"github.com/edr-platform/server/internal/alertstatus"
)

// SecurityMetricsCollector periodically snapshots security KPIs into
// security_metrics_history so the metrics/trend dashboard has real data.
// Previously the table was only ever written by manual entry, so the page was
// always empty (and the UI fell back to fabricated mock values).
type SecurityMetricsCollector struct {
	pool     *pgxpool.Pool
	interval time.Duration
}

// NewSecurityMetricsCollector creates a collector. interval <= 0 defaults to 1h.
func NewSecurityMetricsCollector(pool *pgxpool.Pool, interval time.Duration) *SecurityMetricsCollector {
	if interval <= 0 {
		interval = time.Hour
	}
	return &SecurityMetricsCollector{pool: pool, interval: interval}
}

// Run collects an initial snapshot shortly after start, then every interval.
func (c *SecurityMetricsCollector) Run(ctx context.Context) {
	slog.Info("SecurityMetricsCollector: 開始", "interval", c.interval)

	// Initial snapshot after a short delay (avoid DB load right at boot).
	select {
	case <-ctx.Done():
		return
	case <-time.After(2 * time.Minute):
		trackRun(ctx, "security_metrics_collector", c.runOnce)
	}

	ticker := time.NewTicker(c.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			trackRun(ctx, "security_metrics_collector", c.runOnce)
		}
	}
}

// runOnce records one snapshot of each KPI **per tenant**. Each metric is
// collected defensively: a query error (e.g. a missing table) skips that metric
// and logs a warning rather than aborting the whole snapshot.
//
// **テナントごとに数えて、テナントの行として書きます**（migration 537）。以前は
// 全テナントの合計を 1 行で書いていて、/admin/security-metrics はそれを絞らずに
// 返していたので、どのテナントの画面にも他社を含む全体の数字が出ていました。
// 0 件のテナントにも 0 を書きます —— 行が無いと「測っていない」と区別できません。
func (c *SecurityMetricsCollector) runOnce(ctx context.Context) {
	type metric struct {
		name, unit string
		// from は `FROM <表> WHERE <条件>` の形。テナントの条件はここで足します。
		from string
	}
	metrics := []metric{
		{"total_agents", "count", `FROM agents x WHERE ` + agentstatus.NotGoneSQL},
		{"online_agents", "count", `FROM agents x WHERE last_seen > NOW() - INTERVAL '10 minutes' AND ` + agentstatus.NotGoneSQL},
		{"open_alerts", "count", `FROM alerts x WHERE status NOT IN (` + alertstatus.ClosedSQL + `)`},
		{"alert_count", "count", `FROM alerts x WHERE created_at > NOW() - INTERVAL '24 hours'`},
		{"critical_alerts", "count", `FROM alerts x WHERE severity >= 8 AND created_at > NOW() - INTERVAL '24 hours'`},
		{"open_incidents", "count", `FROM incidents x WHERE status NOT IN (` + alertstatus.IncidentClosedSQL + `)`},
	}

	recorded, failed := 0, 0
	for _, m := range metrics {
		// 1 文でテナントごとの値を書きます。数える文と書く文を分けると、
		// その間にテナントが増減したときに行がずれます。
		tag, err := c.pool.Exec(ctx, `
			INSERT INTO security_metrics_history (metric_name, metric_value, metric_unit, tenant_id)
			SELECT $1, (SELECT COUNT(*) `+m.from+` AND x.tenant_id = t.id), $2, t.id
			  FROM tenants t`, m.name, m.unit)
		if err != nil {
			fail(ctx, err, "SecurityMetricsCollector: 集計に失敗しました", "metric", m.name)
			failed++
			continue
		}
		recorded += int(tag.RowsAffected())
	}
	slog.Info("SecurityMetricsCollector: スナップショット記録完了",
		"rows", recorded, "metrics", len(metrics), "failed", failed)
}
