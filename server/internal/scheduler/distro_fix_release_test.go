package scheduler

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// **修正済みと言えるのは、端末と同じリリースの修正版と比べたときだけ。**
//
// 1 件目は検証環境で実際に誤って修正済みになっていた組（2026-12-22 実測）。
func TestFixedInReleaseUsesOnlyTheHostsOwnRelease(t *testing.T) {
	const jammy = "Ubuntu 22.04.5 LTS"
	for _, c := range []struct {
		name, osVersion, codename, installed, fixed string
		want                                        bool
	}{
		{"別のリリースの修正版より新しいだけ", jammy, "xenial",
			"1.12.20-2ubuntu4.1", "1.10.6-1ubuntu3.6+esm3", false},
		{"上流の修正版は端末のリリースの話ではない", jammy, "upstream",
			"2.9.13+dfsg-1ubuntu0.12", "2.9.5", false},
		{"同じリリースの修正版以上", jammy, "jammy",
			"2.9.13+dfsg-1ubuntu0.12", "2.9.13+dfsg-1ubuntu0.2", true},
		{"同じリリースの修正版より古い", jammy, "jammy",
			"2.9.13+dfsg-1ubuntu0.1", "2.9.13+dfsg-1ubuntu0.2", false},
		{"リリースが分からない端末", "Debian GNU/Linux 12", "", "2.0", "1.0", false},
		{"入っている版が空", jammy, "jammy", "", "1.0", false},
		{"修正版が空", jammy, "jammy", "1.0", "", false},
	} {
		if got := fixedInRelease(c.osVersion, c.codename, c.installed, c.fixed); got != c.want {
			t.Errorf("%s: 修正済み=%v, want %v", c.name, got, c.want)
		}
	}
}

func distroFixHost(t *testing.T, pool *pgxpool.Pool) string {
	t.Helper()
	ctx := context.Background()
	var agentID string
	if err := pool.QueryRow(ctx,
		`INSERT INTO agents (hostname, os_type, os_version, status, last_seen, enrolled_at)
		 VALUES ('distro-fix', 'linux', 'Ubuntu 22.04.5 LTS', 'online', NOW(), NOW()) RETURNING id::text`,
	).Scan(&agentID); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, `DELETE FROM alerts WHERE agent_id=$1::uuid`, agentID)
		_, _ = pool.Exec(ctx, `DELETE FROM vulnerabilities WHERE agent_id=$1::uuid`, agentID)
		_, _ = pool.Exec(ctx, `DELETE FROM endpoint_software WHERE agent_id=$1::uuid`, agentID)
		_, _ = pool.Exec(ctx, `DELETE FROM distro_fix_status WHERE cve_id LIKE 'CVE-2098-%'`)
		_, _ = pool.Exec(ctx, `DELETE FROM agents WHERE id=$1::uuid`, agentID)
	})
	return agentID
}

func distroFixExec(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("seed: %v\n%s", err, sql)
	}
}

// 修正済みになった行のアラートは一緒に閉じ、それ以外のアラートには触らない。
func TestApplyFixesClosesTheMatchingAlertOnly(t *testing.T) {
	pool := recipientsPool(t)
	ctx := context.Background()
	agentID := distroFixHost(t, pool)
	s := NewVulnerabilityScanner(pool, nil)

	const (
		fixedCVE   = "CVE-2098-0001" // jammy で修正済み
		neededCVE  = "CVE-2098-0002" // jammy は未修正。xenial だけ修正版がある
		handledCVE = "CVE-2098-0003" // 修正済みだが、アラートは人が誤検知として閉じてある
	)
	sw := softwareRow{agentID: agentID, name: "dbus", version: "1.12.20-2ubuntu4.1"}
	other := softwareRow{agentID: agentID, name: "dbus-x11", version: "1.12.20-2ubuntu4.1"}
	distroFixExec(t, pool, `INSERT INTO endpoint_software (agent_id, tenant_id, name, version)
		SELECT id, tenant_id, $2, $3 FROM agents WHERE id=$1::uuid`, agentID, sw.name, sw.version)

	var alerts, vulns int
	record := func(sw softwareRow, cveID string) {
		s.recordVulnerability(ctx, sw, &cveEntry{CVEID: cveID, CVSSScore: 6.5, Severity: "medium", Description: "test"},
			MatchUpstreamDistro, &alerts, &vulns, true)
	}
	record(sw, fixedCVE)
	record(sw, neededCVE)
	record(sw, handledCVE)
	record(other, fixedCVE) // 同じ CVE でも別のパッケージ。修正状況は引けていない
	if alerts != 4 {
		t.Fatalf("前提のアラートが %d 件、want 4", alerts)
	}
	distroFixExec(t, pool, `UPDATE alerts SET status='false_positive' WHERE agent_id=$1::uuid AND title=$2`,
		agentID, vulnAlertTitle(handledCVE, sw.name))
	// 同じ題名でも、スキャナーが作ったものでなければ閉じない。
	distroFixExec(t, pool, `INSERT INTO alerts (id, title, severity, status, agent_id, description, created_at, source, tenant_id, rule_key)
		SELECT gen_random_uuid(), $2, 5, 'open', id, 'test', NOW(), 'manual', tenant_id, 'test:manual' FROM agents WHERE id=$1::uuid`,
		agentID, vulnAlertTitle(fixedCVE, sw.name))

	for _, f := range [][4]string{
		{fixedCVE, "jammy", "released", "1.12.20-2ubuntu4.1"},
		{fixedCVE, "xenial", "released", "1.10.6-1ubuntu3.6"},
		{neededCVE, "jammy", "needed", ""},
		{neededCVE, "xenial", "released", "1.10.6-1ubuntu3.6+esm3"},
		{handledCVE, "jammy", "released", "1.12.20-2ubuntu4.1"},
	} {
		distroFixExec(t, pool, `INSERT INTO distro_fix_status (cve_id, package, codename, status, fixed_version)
			VALUES ($1, 'dbus', $2, $3, $4)`, f[0], f[1], f[2], f[3])
	}

	NewDistroFixSync(pool).applyFixes(ctx)

	vulnStatus := func(pkg, cveID string) (got string) {
		if err := pool.QueryRow(ctx, `SELECT status FROM vulnerabilities
			WHERE agent_id=$1::uuid AND affected_package=$2 AND cve_id=$3`, agentID, pkg, cveID).Scan(&got); err != nil {
			t.Fatalf("read vulnerability: %v", err)
		}
		return got
	}
	alertStatus := func(source, pkg, cveID string) (got string, hasResolvedAt bool) {
		if err := pool.QueryRow(ctx, `SELECT status, resolved_at IS NOT NULL FROM alerts
			WHERE agent_id=$1::uuid AND source=$2 AND title=$3`,
			agentID, source, vulnAlertTitle(cveID, pkg)).Scan(&got, &hasResolvedAt); err != nil {
			t.Fatalf("read alert: %v", err)
		}
		return got, hasResolvedAt
	}

	for _, c := range []struct{ pkg, cve, vuln, alert string }{
		{"dbus", fixedCVE, "patched", "auto_resolved"},
		{"dbus", neededCVE, "open", "open"},
		{"dbus", handledCVE, "patched", "false_positive"},
		{"dbus-x11", fixedCVE, "open", "open"},
	} {
		if got := vulnStatus(c.pkg, c.cve); got != c.vuln {
			t.Errorf("%s %s: 行の状態 %q, want %q", c.pkg, c.cve, got, c.vuln)
		}
		got, resolved := alertStatus("vulnerability_scanner", c.pkg, c.cve)
		if got != c.alert {
			t.Errorf("%s %s: アラートの状態 %q, want %q", c.pkg, c.cve, got, c.alert)
		}
		if c.alert == "auto_resolved" && !resolved {
			t.Errorf("%s %s: 閉じたのに resolved_at がありません", c.pkg, c.cve)
		}
	}
	if got, _ := alertStatus("manual", "dbus", fixedCVE); got != "open" {
		t.Errorf("スキャナー以外が作ったアラートを %q にしています", got)
	}
}

// 在庫が 1,000 行を超えても全部読む（以前は LIMIT 1000 で黙って落としていた）。
// 版が NULL の行が混ざっていても、そこで止まらない。
func TestLoadInventoryReadsEveryRow(t *testing.T) {
	pool := recipientsPool(t)
	agentID := distroFixHost(t, pool)
	const n = 1390
	distroFixExec(t, pool, `INSERT INTO endpoint_software (agent_id, tenant_id, name, version)
		SELECT a.id, a.tenant_id, 'pkg-' || g, CASE WHEN g = 1 THEN NULL ELSE '1.0' END FROM agents a, generate_series(1, $2::int) g WHERE a.id=$1::uuid`,
		agentID, n)

	software, err := NewVulnerabilityScanner(pool, nil).loadInventory(context.Background())
	if err != nil {
		t.Fatalf("loadInventory: %v", err)
	}
	got := 0
	for _, sw := range software {
		if sw.agentID == agentID {
			got++
		}
	}
	if got != n {
		t.Errorf("読めた在庫 %d 行, want %d", got, n)
	}
}
