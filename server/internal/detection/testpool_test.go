package detection

import (
	"context"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// detectionTestPool は TEST_DATABASE_URL が設定されていれば接続プールを返し、
// 未設定なら統合テストをスキップする（scheduler の統合テストと同方式）。
// ローカルでは `make coverage`（一時 PostgreSQL 自動起動）で TEST_DATABASE_URL が渡る。
//
// 以前は heartbeat_monitor_integration_test.go にあった。ハートビート監視を
// api の 1 本に統合したとき（台帳 P4-21、2026-12-16）にここへ移した。
func detectionTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL 未設定 — DB統合テストをスキップします")
	}
	pool, err := pgxpool.New(context.Background(), dbURL)
	if err != nil {
		t.Fatalf("DB接続に失敗: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}
