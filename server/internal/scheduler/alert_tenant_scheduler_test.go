package scheduler

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// スケジューラの書き手（ここではハートビート監視と脆弱性スキャン）が、端末のテナントに
// アラートを書くこと（段階 0）。形は TestAgentAlertWritersSetAgentTenant が全体で留める。
// ここでは **SQL が本物の DB で通り、値が端末のテナントになる**ことを 2 本で確かめる。
func agentInNewTenant(t *testing.T, pool *pgxpool.Pool) (agentID, tenantID string) {
	t.Helper()
	ctx := context.Background()
	tenantID = uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $3)`,
		tenantID, "sched-tenant "+tenantID[:8], "sched-tenant-"+tenantID[:8]); err != nil {
		t.Fatalf("テナントを作れません: %v", err)
	}
	if err := pool.QueryRow(ctx,
		`INSERT INTO agents (hostname, os_type, status, last_seen, enrolled_at, tenant_id)
		 VALUES ('sched-tenant', 'linux', 'online', NOW(), NOW(), $1) RETURNING id::text`, tenantID).Scan(&agentID); err != nil {
		t.Fatalf("端末を作れません: %v", err)
	}
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = pool.Exec(bg, `DELETE FROM alerts WHERE agent_id = $1::uuid`, agentID)
		_, _ = pool.Exec(bg, `DELETE FROM vulnerabilities WHERE agent_id = $1::uuid`, agentID)
		_, _ = pool.Exec(bg, `DELETE FROM agents WHERE id = $1::uuid`, agentID)
		_, _ = pool.Exec(bg, `DELETE FROM tenants WHERE id = $1`, tenantID)
	})
	return agentID, tenantID
}

func alertTenantsOf(t *testing.T, pool *pgxpool.Pool, agentID string) []string {
	t.Helper()
	rows, err := pool.Query(context.Background(),
		`SELECT tenant_id::text FROM alerts WHERE agent_id = $1::uuid`, agentID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSchedulerAlertsLandInAgentTenant(t *testing.T) {
	pool := recipientsPool(t)
	ctx := context.Background()

	t.Run("ハートビート監視", func(t *testing.T) {
		agent, tenant := agentInNewTenant(t, pool)
		NewHeartbeatMonitor(pool).createOfflineAlert(ctx, agent, "sched-tenant", "192.0.2.1")
		got := alertTenantsOf(t, pool, agent)
		if len(got) != 1 || got[0] != tenant {
			t.Fatalf("オフラインアラートのテナント = %v, want [%s]（端末のテナント）", got, tenant)
		}
	})

	t.Run("脆弱性スキャン", func(t *testing.T) {
		agent, tenant := agentInNewTenant(t, pool)
		s := NewVulnerabilityScanner(pool, nil)
		cve := &cveEntry{CVEID: "CVE-2099-7001", CVSSScore: 7.8, Severity: "high", Description: "tenant"}
		var alerts, vulns int
		s.recordVulnerability(ctx, softwareRow{agentID: agent, name: "vim", version: "8.2.0"}, cve, MatchExact, &alerts, &vulns, true)
		got := alertTenantsOf(t, pool, agent)
		if len(got) != 1 || got[0] != tenant {
			t.Fatalf("脆弱性アラートのテナント = %v, want [%s]（端末のテナント）", got, tenant)
		}
	})
}

// **オフラインのアラートが既にあっても、端末を offline にする。**
//
// 以前は detection にもハートビート監視があり、同じ題名のアラートを作った。
// こちらは直近 10 分にその題名のアラートがある端末を探す対象から外していたので、
// detection が先に鳴らすと status が online のまま残った（台帳 P4-21、2026-12-11 に
// ENDPOINT-01 で実測）。監視は 2026-12-16 に 1 本へ統合したが、瞬断を繰り返す端末では
// 自分の 10 分前のアラートが同じ形で残るので、この性質は今も要る。
// アラートは重複させない（1 件のまま）。
func TestHeartbeatMonitorMarksOfflineEvenIfDetectionAlertedFirst(t *testing.T) {
	pool := recipientsPool(t)
	ctx := context.Background()
	agent, _ := agentInNewTenant(t, pool)
	if _, err := pool.Exec(ctx,
		`UPDATE agents SET last_seen = NOW() - INTERVAL '6 minutes' WHERE id = $1::uuid`, agent); err != nil {
		t.Fatal(err)
	}
	// 別の書き手が先に作ったアラート。**題名はわざと違えてある** —— 重複の判定は
	// 出自（source='heartbeat'）で見るので、題名が変わっても 2 件目を作らない
	// （以前は題名の LIKE で見ていて、題名を変えると黙って外れる形だった）。
	if _, err := pool.Exec(ctx,
		`INSERT INTO alerts (rule_key, agent_id, title, description, severity, status, source, tenant_id)
		 SELECT 'detector:heartbeat', $1::uuid, '端末が応答しません: sched-tenant', '別の書き手', 8, 'open', 'heartbeat', tenant_id
		 FROM agents WHERE id = $1::uuid`, agent); err != nil {
		t.Fatalf("detection 側のアラートを作れません: %v", err)
	}

	NewHeartbeatMonitor(pool).check(ctx)

	var status string
	if err := pool.QueryRow(ctx, `SELECT status FROM agents WHERE id = $1::uuid`, agent).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "offline" {
		t.Fatalf("**既にアラートのある端末を offline にしていません**（status=%q）。"+
			"落ちた端末が画面で online のまま残り、status を見る処理が外れます", status)
	}
	if got := alertTenantsOf(t, pool, agent); len(got) != 1 {
		t.Fatalf("オフラインのアラートが %d 件です（既にある 1 件のまま、重複させないこと）", len(got))
	}
}

// 誰もアラートを作っていなければ、こちらが作って offline にする（従来どおり）。
func TestHeartbeatMonitorAlertsAndMarksOffline(t *testing.T) {
	pool := recipientsPool(t)
	ctx := context.Background()
	agent, _ := agentInNewTenant(t, pool)
	if _, err := pool.Exec(ctx,
		`UPDATE agents SET last_seen = NOW() - INTERVAL '6 minutes' WHERE id = $1::uuid`, agent); err != nil {
		t.Fatal(err)
	}
	NewHeartbeatMonitor(pool).check(ctx)
	var status string
	if err := pool.QueryRow(ctx, `SELECT status FROM agents WHERE id = $1::uuid`, agent).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "offline" {
		t.Fatalf("status=%q, want offline", status)
	}
	if got := alertTenantsOf(t, pool, agent); len(got) != 1 {
		t.Fatalf("オフラインのアラートが %d 件（want 1）", len(got))
	}
}

// **退役した端末は対象に入らない**（以前 detection 側の監視にあった試験
// TestHeartbeatMonitor_SkipsInactiveAgents を、統合に合わせてこちらへ移した）。
//
// detection 側は status を書き換えずに「退役以外」を拾っていたので、除外の語彙から
// 'deleted' が漏れたとき、削除済みの端末 2 台が 10 分ごとにアラートを作り続けた
// （2026-09-29、30 日で 1,354 件）。こちらは status='online' の行だけを拾い、
// 拾った端末を offline にするので、退役した端末も、既に offline の端末も鳴らない。
func TestHeartbeatMonitorSkipsRetiredAgents(t *testing.T) {
	pool := recipientsPool(t)
	ctx := context.Background()
	for _, st := range []string{"offline", "inactive", "deleted", "isolated"} {
		t.Run(st, func(t *testing.T) {
			agent, _ := agentInNewTenant(t, pool)
			if _, err := pool.Exec(ctx,
				`UPDATE agents SET status = $2, last_seen = NOW() - INTERVAL '40 days' WHERE id = $1::uuid`,
				agent, st); err != nil {
				t.Fatal(err)
			}
			NewHeartbeatMonitor(pool).check(ctx)
			if got := alertTenantsOf(t, pool, agent); len(got) != 0 {
				t.Fatalf("status=%s の端末にオフラインのアラートが %d 件できました（want 0）", st, len(got))
			}
			var after string
			if err := pool.QueryRow(ctx, `SELECT status FROM agents WHERE id = $1::uuid`, agent).Scan(&after); err != nil {
				t.Fatal(err)
			}
			if after != st {
				t.Fatalf("status が %s → %s に書き換わりました（退役した端末は触らない）", st, after)
			}
		})
	}
}

// **1 回の見回りで、問い合わせ 1 回分より多い端末を全部拾い切る**（#2519 の Codex の
// 指摘）。以前は LIMIT 20 の 1 回きりで、残りは次の見回り（2 分後）へ回っていた。
// 1 回分を 2 件に絞り、落ちた端末 5 台が 1 回の check で全部 offline になることを見る。
func TestHeartbeatMonitorDrainsAllOverdueAgentsInOneCheck(t *testing.T) {
	pool := recipientsPool(t)
	ctx := context.Background()
	old := heartbeatBatch
	heartbeatBatch = 2
	t.Cleanup(func() { heartbeatBatch = old })

	var agents []string
	for i := 0; i < 5; i++ {
		agent, _ := agentInNewTenant(t, pool)
		if _, err := pool.Exec(ctx,
			`UPDATE agents SET last_seen = NOW() - INTERVAL '6 minutes' WHERE id = $1::uuid`, agent); err != nil {
			t.Fatal(err)
		}
		agents = append(agents, agent)
	}
	NewHeartbeatMonitor(pool).check(ctx)
	for _, agent := range agents {
		var status string
		if err := pool.QueryRow(ctx, `SELECT status FROM agents WHERE id = $1::uuid`, agent).Scan(&status); err != nil {
			t.Fatal(err)
		}
		if status != "offline" {
			t.Fatalf("1 回の check で拾い切れていません（%s が status=%q）", agent, status)
		}
		if got := alertTenantsOf(t, pool, agent); len(got) != 1 {
			t.Fatalf("%s のオフラインのアラートが %d 件（want 1）", agent, len(got))
		}
	}
}
