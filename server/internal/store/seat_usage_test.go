package store_test

import (
	"context"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/store"
)

// 契約台数の観測が**その日のピークを残す**こと（利用規約 §7.2 の翌月精算の根拠）。
//
// TEST_DATABASE_URL が無ければ skip。**skip は「通った」ではない。**
//
// ★**上書きだと日中の超過が消える。** 観測は 1 時間ごとなので、1 日に何度も書く。
// 朝 100 台・昼に退役して夕方 40 台なら、上書きではその日の超過が 0 と記録され、
// **請求から丸ごと落ちる**。GREATEST で押し上げていることをここで留める。
func TestSeatObservationKeepsTheDailyPeak(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping DB integration tests")
	}
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatalf("接続できません: %v", err)
	}
	t.Cleanup(pool.Close)
	ctx := context.Background()

	// **共有 DB を消さない。** この試験は 1 日 1 行の表を触るので、自分が作った
	// 今日の行だけを片付ける（他の package の fixture には触れない）。
	t.Cleanup(func() {
		if _, err := pool.Exec(context.Background(),
			`DELETE FROM seat_usage_daily WHERE day = CURRENT_DATE`); err != nil {
			t.Logf("後片付けに失敗しました: %v", err)
		}
	})
	if _, err := pool.Exec(ctx,
		`DELETE FROM seat_usage_daily WHERE day = CURRENT_DATE`); err != nil {
		t.Fatalf("前処理: %v", err)
	}

	s := store.NewSeatUsageStore(pool)

	read := func() (active, limit, overage, rows int) {
		t.Helper()
		if err := pool.QueryRow(ctx, `
			SELECT COALESCE(MAX(agents_active),0), COALESCE(MAX(agent_limit),0),
			       COALESCE(MAX(overage),0), COUNT(*)
			  FROM seat_usage_daily
			 WHERE day = CURRENT_DATE`).
			Scan(&active, &limit, &overage, &rows); err != nil {
			t.Fatalf("読めません: %v", err)
		}
		return
	}

	// 朝: 100 台（上限 10）→ 超過 90
	if err := s.RecordObservation(ctx, 100, 10); err != nil {
		t.Fatalf("1 回目: %v", err)
	}
	// 夕方: 40 台に減った（上限 10）→ 超過 30
	if err := s.RecordObservation(ctx, 40, 10); err != nil {
		t.Fatalf("2 回目: %v", err)
	}

	active, limit, overage, rows := read()
	if rows != 1 {
		t.Errorf("1 日 1 行に畳めていません（%d 行）。ON CONFLICT (day) が "+
			"migration の一意制約と合っていない可能性があります", rows)
	}
	if overage != 90 {
		t.Errorf("その日の超過が %d（期待 90）。**上書きで日中のピークが消えています**", overage)
	}
	if active != 100 {
		t.Errorf("その日の台数が %d（期待 100）", active)
	}
	if limit != 10 {
		t.Errorf("上限が %d（期待 10）", limit)
	}
}

// 無制限（agent_limit = 0）では超過を立てないこと。
// プランの既定値が 0 のとき、active をそのまま超過にすると**全台が超過**になる。
func TestUnlimitedPlanHasNoOverage(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping DB integration tests")
	}
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatalf("接続できません: %v", err)
	}
	t.Cleanup(pool.Close)
	ctx := context.Background()
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(),
			`DELETE FROM seat_usage_daily WHERE day = CURRENT_DATE`)
	})
	if _, err := pool.Exec(ctx,
		`DELETE FROM seat_usage_daily WHERE day = CURRENT_DATE`); err != nil {
		t.Fatalf("前処理: %v", err)
	}

	s := store.NewSeatUsageStore(pool)
	if err := s.RecordObservation(ctx, 500, 0); err != nil {
		t.Fatalf("記録できません: %v", err)
	}

	var overage int
	if err := pool.QueryRow(ctx, `
		SELECT COALESCE(MAX(overage),0) FROM seat_usage_daily
		 WHERE day = CURRENT_DATE`).Scan(&overage); err != nil {
		t.Fatalf("読めません: %v", err)
	}
	if overage != 0 {
		t.Errorf("無制限なのに超過 %d を立てています", overage)
	}
}
