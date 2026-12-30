package scheduler

import (
	"context"
	"os"
	"testing"

	"github.com/edr-platform/server/internal/store/dbtest"
)

// TestCheckCPUMemory_FlagsHighUsage proves the fleet health alerter fix: an
// online agent whose persisted heartbeat metrics exceed the CPU/memory
// thresholds is now flagged (previously the query read a non-existent
// agents.settings column and never fired).
func TestCheckCPUMemory_FlagsHighUsage(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping agent metrics coverage test")
	}
	pool, err := dbtest.NewSystemPool(context.Background(), url)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	ctx := context.Background()

	// Online agent with 95% CPU and 7500/8000 MB (~94%) memory, metrics fresh.
	var agentID string
	if err := pool.QueryRow(ctx,
		`INSERT INTO agents (hostname, os_type, status, last_seen, enrolled_at,
		     total_memory_mb, cpu_usage, memory_usage_mb, metrics_updated_at)
		 VALUES ('cov-metrics', 'linux', 'online', NOW(), NOW(),
		     8000, 95, 7500, NOW()) RETURNING id::text`).Scan(&agentID); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(ctx, "DELETE FROM agents WHERE id=$1", agentID) })

	issues := NewAgentHealthAlerter(pool, nil).checkCPUMemory(ctx)
	found := false
	for _, is := range issues {
		if is.agentID == agentID {
			found = true
		}
	}
	if !found {
		t.Fatalf("high-CPU/memory agent %s not flagged by checkCPUMemory", agentID)
	}
}

// 古いメトリクスでは鳴らさない。online でもメトリクスが届いていない端末は
// ある（Windows の gRPC ハートビートがメタデータの日本語で毎回失敗し、
// メトリクスを運ばない REST に落ちていた。2026-10-21）。1 日前の 100% で
// 毎時ヘルス警告が鳴り続けた。
func TestCheckCPUMemory_IgnoresStaleMetrics(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping agent metrics coverage test")
	}
	pool, err := dbtest.NewSystemPool(context.Background(), url)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	ctx := context.Background()

	var stale, fresh string
	for _, c := range []struct {
		dst *string
		age string
	}{{&stale, "20 hours"}, {&fresh, "1 minute"}} {
		if err := pool.QueryRow(ctx,
			`INSERT INTO agents (hostname, os_type, status, last_seen, enrolled_at,
			     total_memory_mb, cpu_usage, memory_usage_mb, metrics_updated_at)
			 VALUES ('cov-metrics-age', 'windows', 'online', NOW(), NOW(),
			     8000, 100, 1000, NOW() - $1::interval) RETURNING id::text`, c.age).Scan(c.dst); err != nil {
			t.Fatalf("seed agent: %v", err)
		}
		id := *c.dst
		t.Cleanup(func() { _, _ = pool.Exec(ctx, "DELETE FROM agents WHERE id=$1", id) })
	}

	flagged := map[string]bool{}
	for _, is := range NewAgentHealthAlerter(pool, nil).checkCPUMemory(ctx) {
		flagged[is.agentID] = true
	}
	if flagged[stale] {
		t.Fatal("20 時間前の CPU 100% でヘルス警告を出しました。**届いていないメトリクスで鳴っています**")
	}
	if !flagged[fresh] {
		t.Fatal("1 分前の CPU 100% で鳴りません。鮮度の条件が厳しすぎます")
	}
}

// ハートビートは届くのにメトリクスが止まった端末は、「メトリクス未着」で知らせる。
// 鮮度の条件だけだと、その端末の CPU/メモリ警告が黙って止まる（誤報が無音に変わる）。
func TestMetricsNotArrivingIsReported(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping agent metrics coverage test")
	}
	pool, err := dbtest.NewSystemPool(context.Background(), url)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	ctx := context.Background()

	seed := func(lastSeen, metricsAge string, metricsNull bool) string {
		t.Helper()
		var id string
		q := `INSERT INTO agents (hostname, os_type, status, last_seen, enrolled_at, cpu_usage, metrics_updated_at)
		      VALUES ('cov-metrics-silent', 'windows', 'online', NOW() - $1::interval, NOW(), 10,
		              CASE WHEN $3 THEN NULL ELSE NOW() - $2::interval END) RETURNING id::text`
		if err := pool.QueryRow(ctx, q, lastSeen, metricsAge, metricsNull).Scan(&id); err != nil {
			t.Fatalf("seed agent: %v", err)
		}
		t.Cleanup(func() { _, _ = pool.Exec(ctx, "DELETE FROM agents WHERE id=$1", id) })
		return id
	}
	silent := seed("30 seconds", "20 hours", false) // ハートビートは届く・メトリクスは 20 時間前
	fresh := seed("30 seconds", "1 minute", false)  // 正常
	never := seed("30 seconds", "0 seconds", true)  // 一度も送ったことがない
	gone := seed("2 hours", "20 hours", false)      // ハートビートも止まっている（別の警告の仕事）

	got := map[string]bool{}
	for _, is := range NewAgentHealthAlerter(pool, nil).checkMetricsNotArriving(ctx) {
		got[is.agentID] = true
	}
	if !got[silent] {
		t.Fatal("メトリクスが 20 時間届いていない端末を知らせていません。CPU/メモリの警告が黙って止まります")
	}
	if got[fresh] || got[never] || got[gone] {
		t.Fatalf("知らせなくてよい端末まで出しました: fresh=%v never=%v gone=%v", got[fresh], got[never], got[gone])
	}
}

// メトリクスが戻った端末の「メトリクス未着」は自動で閉じる。戻っていない端末と、
// 人が閉じたものは触らない。
func TestMetricsNotArrivingAutoResolvesWhenMetricsReturn(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping agent metrics coverage test")
	}
	pool, err := dbtest.NewSystemPool(context.Background(), url)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	ctx := context.Background()

	agent := func(metricsAge string) string {
		t.Helper()
		var id string
		if err := pool.QueryRow(ctx, `INSERT INTO agents (hostname, os_type, status, last_seen, enrolled_at, cpu_usage, metrics_updated_at)
			VALUES ('cov-metrics-recover', 'windows', 'online', NOW(), NOW(), 5, NOW() - $1::interval) RETURNING id::text`, metricsAge).Scan(&id); err != nil {
			t.Fatalf("seed agent: %v", err)
		}
		t.Cleanup(func() {
			_, _ = pool.Exec(ctx, "DELETE FROM alerts WHERE agent_id=$1::uuid", id)
			_, _ = pool.Exec(ctx, "DELETE FROM agents WHERE id=$1", id)
		})
		return id
	}
	alert := func(agentID, status string) string {
		t.Helper()
		var id string
		if err := pool.QueryRow(ctx, `INSERT INTO alerts (agent_id, severity, title, description, status, source)
			VALUES ($1::uuid, 5, 'エージェント cov-metrics-recover'||$2, 'seeded', $3, 'agent_health') RETURNING id::text`,
			agentID, metricsSilentTitleSuffix, status).Scan(&id); err != nil {
			t.Fatalf("seed alert: %v", err)
		}
		return id
	}
	status := func(id string) string {
		t.Helper()
		var s string
		if err := pool.QueryRow(ctx, `SELECT status FROM alerts WHERE id=$1::uuid`, id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}

	recovered := agent("1 minute")
	stillSilent := agent("20 hours")
	aRecovered := alert(recovered, "open")
	aHumanClosed := alert(recovered, "false_positive")
	aSilent := alert(stillSilent, "open")

	NewAgentHealthAlerter(pool, nil).resolveRecoveredMetricsAlerts(ctx)

	if got := status(aRecovered); got != "auto_resolved" {
		t.Fatalf("メトリクスが戻った端末の警告が %s のまま（開いたまま嘘をつきます）", got)
	}
	if got := status(aSilent); got != "open" {
		t.Fatalf("まだ届いていない端末の警告を閉じました（%s）", got)
	}
	if got := status(aHumanClosed); got != "false_positive" {
		t.Fatalf("人が閉じた判断を上書きしました（%s）", got)
	}
}
