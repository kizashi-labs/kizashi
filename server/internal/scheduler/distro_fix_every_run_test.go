package scheduler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// 新しく照会する CVE が無い回でも、修正済みかどうかは判定する。
//
// 照会済みの CVE について、端末のパッケージだけが新しくなった場合がこれに当たる。
func TestDistroFixesAreJudgedEvenWhenNothingIsPending(t *testing.T) {
	pool := recipientsPool(t)
	ctx := context.Background()
	agentID := distroFixHost(t, pool)
	const cve, fixed = "CVE-2098-0201", "1.12.20-2ubuntu4.1"
	sw := softwareRow{agentID: agentID, name: "dbus", version: "1.12.20-2ubuntu4"}
	distroFixExec(t, pool, `INSERT INTO endpoint_software (agent_id, tenant_id, name, version)
		SELECT id, tenant_id, $2, $3 FROM agents WHERE id=$1::uuid`, agentID, sw.name, sw.version)
	var alerts, vulns int
	NewVulnerabilityScanner(pool, nil).recordVulnerability(ctx, sw,
		&cveEntry{CVEID: cve, CVSSScore: 6.5, Severity: "medium", Description: "test"},
		MatchUpstreamDistro, &alerts, &vulns, true)
	distroFixExec(t, pool, `INSERT INTO distro_fix_status (cve_id, package, codename, status, fixed_version)
		VALUES ($1, 'dbus', 'jammy', 'released', $2)`, cve, fixed)

	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	d := NewDistroFixSync(pool)
	d.baseURL, d.redHat = srv.URL, srv.URL
	run := func() (status string) {
		t.Helper()
		d.syncDistroFixes(ctx)
		if requests != 0 {
			t.Fatalf("前提が違います: 照会待ちの CVE があり、%d 件照会しました", requests)
		}
		if err := pool.QueryRow(ctx, `SELECT status FROM vulnerabilities WHERE agent_id=$1::uuid AND cve_id=$2`,
			agentID, cve).Scan(&status); err != nil {
			t.Fatal(err)
		}
		return status
	}

	if got := run(); got != "open" {
		t.Fatalf("修正版より古いのに %q です", got)
	}
	distroFixExec(t, pool, `UPDATE endpoint_software SET version=$2 WHERE agent_id=$1::uuid`, agentID, fixed)
	if got := run(); got != "patched" {
		t.Errorf("更新で直ったのに %q のままです, want patched", got)
	}
}
