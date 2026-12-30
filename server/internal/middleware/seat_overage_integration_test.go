//go:build integration

package middleware_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/license"
	"github.com/edr-platform/server/internal/middleware"
)

// RecordSeatOverage covers the path that the unit-level Lite tests in
// lite_e2e_test.go intentionally skip — the middleware queries Postgres
// for the current active-agent count via Manager.GetUsage, so it cannot
// be exercised without a real DB. This file fills that gap behind the
// `integration` build tag, mirroring the pattern in
// server/internal/api/integration_test.go.
//
// ★**2026-11-16 に期待を入れ替えた。** それまでは上限で 402 を返すことを
// 確かめていたが、利用規約 §7.2 は超過を認めて翌月精算すると定めており、
// 実装は拒否をやめて記録する側に替えた（台帳 P3-3）。
//
// ★**この file は `//go:build integration` なので、普通の `go test` では
// コンパイルすらされない。** 旧名 EnforceAgentLimit を参照したまま残っていても
// 手元では気づけず、CI の integration も internal/detection だけを回している。
// **上限の振る舞いを変えるときは、ここを忘れないこと。**
//
// Run locally:
//
//	TEST_DB_URL=postgres://edr:edr_dev_password@localhost:5432/edrplatform?sslmode=disable \
//	  go test -tags integration -run TestRecordSeatOverage ./server/internal/middleware/...
//
// Safety: the test rewrites license_info row id=1 and inserts agent
// rows tagged hostname='lite-integration-test-N'. Both are restored /
// cleaned up in t.Cleanup so a clean abort leaves no residue. POINT
// `TEST_DB_URL` AT A NON-PROD DB.

const testHostnamePrefix = "lite-integration-test-"

func setupTestDB(t *testing.T) *pgxpool.Pool {
	t.Helper()

	dbURL := os.Getenv("TEST_DB_URL")
	if dbURL == "" {
		t.Skip("TEST_DB_URL not set — skipping integration test (set TEST_DB_URL to point at a non-prod DB)")
	}

	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Fatalf("test DB connect: %v", err)
	}
	t.Cleanup(pool.Close)

	if err := pool.Ping(ctx); err != nil {
		t.Fatalf("test DB ping: %v", err)
	}
	return pool
}

// snapshotLicense captures the row that the test is about to mutate so
// t.Cleanup can put it back. Without this an aborted test leaves the
// shared dev DB in whatever state the last assertion saw.
type licenseSnapshot struct {
	plan       string
	agentLimit int
	userLimit  int
	features   []string
	expiresAt  time.Time
}

func snapshotLicense(t *testing.T, pool *pgxpool.Pool) licenseSnapshot {
	t.Helper()
	var snap licenseSnapshot
	err := pool.QueryRow(context.Background(),
		`SELECT plan, agent_limit, user_limit, features, expires_at FROM license_info WHERE id=1`,
	).Scan(&snap.plan, &snap.agentLimit, &snap.userLimit, &snap.features, &snap.expiresAt)
	if err != nil {
		t.Fatalf("snapshot license_info: %v", err)
	}
	return snap
}

func restoreLicense(t *testing.T, pool *pgxpool.Pool, snap licenseSnapshot) {
	t.Helper()
	_, err := pool.Exec(context.Background(),
		`UPDATE license_info SET plan=$1, agent_limit=$2, user_limit=$3, features=$4, expires_at=$5 WHERE id=1`,
		snap.plan, snap.agentLimit, snap.userLimit, snap.features, snap.expiresAt,
	)
	if err != nil {
		t.Logf("WARN: failed to restore license_info to %+v: %v", snap, err)
	}
}

// setLicense rewrites license_info to the test plan and clears the
// Manager cache so the next GetUsage reads the new row.
func setLicense(t *testing.T, pool *pgxpool.Pool, mgr *license.Manager, plan string, agentLimit int) {
	t.Helper()
	features := []string{license.FeatureBasicDetection, license.FeatureAlerts}
	if plan != license.PlanFree {
		features = append(features, license.FeatureReports)
	}
	if plan == license.PlanStarter || plan == license.PlanProfessional || plan == license.PlanEnterprise {
		features = append(features, license.FeatureMDM)
	}
	_, err := pool.Exec(context.Background(),
		`UPDATE license_info SET plan=$1, agent_limit=$2, user_limit=3, features=$3, expires_at=NOW()+INTERVAL '30 days' WHERE id=1`,
		plan, agentLimit, features,
	)
	if err != nil {
		t.Fatalf("set license to %s/%d: %v", plan, agentLimit, err)
	}
	mgr.SetCurrentLicenseForTest(nil) // invalidate cache; next GetCurrentLicense reloads from DB
}

// seedAgents inserts N active-online agent rows tagged with the test
// hostname prefix so cleanup is unambiguous. Uses the legacy soft-delete
// convention from license/manager.go (counts WHERE status != 'deleted').
func seedAgents(t *testing.T, pool *pgxpool.Pool, n int) {
	t.Helper()
	ctx := context.Background()
	// Wipe any leftover from an earlier aborted run before seeding.
	_, _ = pool.Exec(ctx, `DELETE FROM agents WHERE hostname LIKE $1`, testHostnamePrefix+"%")
	for i := 0; i < n; i++ {
		_, err := pool.Exec(ctx,
			`INSERT INTO agents (hostname, os_type, status, last_seen, enrolled_at)
			 VALUES ($1, 'linux', 'online', NOW(), NOW())`,
			fmt.Sprintf("%s%d", testHostnamePrefix, i),
		)
		if err != nil {
			t.Fatalf("seed agent %d: %v", i, err)
		}
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM agents WHERE hostname LIKE $1`, testHostnamePrefix+"%")
	})
}

// recorder は記録された観測を覚えておくだけのもの。
//
// **「拒否しない」だけを確かめて終えないため。** 記録がないまま通すのは
// 「超過し放題」で、§7.2 の精算する側が欠ける。
type recorder struct {
	calls  int
	active int
	limit  int
}

func (r *recorder) RecordObservation(_ context.Context, active, limit int) error {
	r.calls++
	r.active, r.limit = active, limit
	return nil
}

// gateRouter wires the middleware over a single GET /probe endpoint.
func gateRouter(mgr *license.Manager, rec middleware.SeatRecorder) http.Handler {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/probe", middleware.RecordSeatOverage(mgr, rec), func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	})
	return r
}

func probe(t *testing.T, h http.Handler) (int, map[string]any) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	resp, err := http.Get(srv.URL + "/probe")
	if err != nil {
		t.Fatalf("GET /probe: %v", err)
	}
	defer resp.Body.Close()
	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	return resp.StatusCode, body
}

// ─── Lite plan ────────────────────────────────────────────────────

func TestRecordSeatOverage_Lite_BelowCap_Allows(t *testing.T) {
	pool := setupTestDB(t)
	snap := snapshotLicense(t, pool)
	t.Cleanup(func() { restoreLicense(t, pool, snap) })

	mgr := license.NewManager(pool)
	setLicense(t, pool, mgr, license.PlanLite, 10)
	seedAgents(t, pool, 5) // 5 active < 10 limit

	rec := &recorder{}
	status, _ := probe(t, gateRouter(mgr, rec))
	if status != http.StatusOK {
		t.Errorf("Lite 5/10: status = %d, want 200", status)
	}
	if rec.calls != 0 {
		t.Errorf("上限内で超過を記録しています（%d 回）", rec.calls)
	}
}

func TestRecordSeatOverage_Lite_AtCap_PassesAndRecords(t *testing.T) {
	pool := setupTestDB(t)
	snap := snapshotLicense(t, pool)
	t.Cleanup(func() { restoreLicense(t, pool, snap) })

	mgr := license.NewManager(pool)
	setLicense(t, pool, mgr, license.PlanLite, 10)
	seedAgents(t, pool, 10) // 10 active == 10 limit → CanAddAgents = false

	rec := &recorder{}
	status, body := probe(t, gateRouter(mgr, rec))
	// **拒否しない**（§7.2 の翌月精算）。
	if status != http.StatusOK {
		t.Errorf("Lite 10/10: status = %d, want 200（§7.2 は超過を認めて翌月精算する）", status)
	}
	if body["error"] == "agent_limit_reached" {
		t.Errorf("拒否の応答が残っています: %v", body)
	}
	// **記録される。** これがないと精算に回る数字が残らない。
	if rec.calls != 1 {
		t.Fatalf("超過を記録していません（%d 回）", rec.calls)
	}
	if rec.limit != 10 {
		t.Errorf("記録した上限が違います: limit=%d（期待 10）", rec.limit)
	}
}

// Regression guard for the v1.3.2 fix: a Lite tenant who bought 5 EP
// (the minimum) reaches its cap at 5 active agents, not 45 (the tier max
// from planAgentLimit). If the webhook ever reverts to writing
// planAgentLimit instead of the Stripe subscription quantity, the cap
// silently becomes 45.
//
// ★**以前はこれを 402 で見ていた。** 拒否をやめたので、**記録された上限の値**で
// 同じことを見る（5/5 で超過として記録され、limit=5 であること）。
// 45 に化けていれば超過にならず、記録も立たない。
func TestRecordSeatOverage_Lite_Min5_AtCap_RecordsPurchasedQuantity(t *testing.T) {
	pool := setupTestDB(t)
	snap := snapshotLicense(t, pool)
	t.Cleanup(func() { restoreLicense(t, pool, snap) })

	mgr := license.NewManager(pool)
	setLicense(t, pool, mgr, license.PlanLite, 5)
	seedAgents(t, pool, 5)

	rec := &recorder{}
	status, _ := probe(t, gateRouter(mgr, rec))
	if status != http.StatusOK {
		t.Errorf("Lite 5/5 (min EP): status = %d, want 200", status)
	}
	if rec.calls != 1 {
		t.Fatalf("5/5 が超過として記録されていません（%d 回）。"+
			"Lite の agent_limit が購入数ではなく tier max（45）になっている可能性があります",
			rec.calls)
	}
	if rec.limit != 5 {
		t.Errorf("記録された上限が %d（期待 5）。購入数ではなく tier max を書いていませんか", rec.limit)
	}
}

// ─── Other tiers — sanity checks ──────────────────────────────────

func TestRecordSeatOverage_Free_AtCap_PassesAndRecords(t *testing.T) {
	pool := setupTestDB(t)
	snap := snapshotLicense(t, pool)
	t.Cleanup(func() { restoreLicense(t, pool, snap) })

	mgr := license.NewManager(pool)
	setLicense(t, pool, mgr, license.PlanFree, 5)
	seedAgents(t, pool, 5)

	rec := &recorder{}
	status, _ := probe(t, gateRouter(mgr, rec))
	if status != http.StatusOK {
		t.Errorf("Free 5/5: status = %d, want 200", status)
	}
	if rec.calls != 1 || rec.limit != 5 {
		t.Errorf("5/5 が超過として記録されていません: calls=%d limit=%d", rec.calls, rec.limit)
	}
}

func TestRecordSeatOverage_Enterprise_Unlimited_Allows(t *testing.T) {
	pool := setupTestDB(t)
	snap := snapshotLicense(t, pool)
	t.Cleanup(func() { restoreLicense(t, pool, snap) })

	mgr := license.NewManager(pool)
	// Enterprise: agent_limit=0 means unlimited per planAgentLimits[Enterprise]=0.
	setLicense(t, pool, mgr, license.PlanEnterprise, 0)
	seedAgents(t, pool, 100)

	rec := &recorder{}
	status, _ := probe(t, gateRouter(mgr, rec))
	if status != http.StatusOK {
		t.Errorf("Enterprise 100/unlimited: status = %d, want 200", status)
	}
	// 無制限では超過が立たないので、記録もしない。
	if rec.calls != 0 {
		t.Errorf("無制限なのに超過を記録しています（%d 回）", rec.calls)
	}
}
