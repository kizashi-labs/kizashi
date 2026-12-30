package dbtest

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestOnlyTheOverlapIsRetried(t *testing.T) {
	overlap := `materialization range [a, b) overlaps with existing range [a, b) in materialization_ranges table for continuous aggregate "public"."x"`
	concurrent := `could not refresh continuous aggregate "x" due to a concurrent refresh`
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"重なり", &pgconn.PgError{Code: "22023", Message: overlap}, true},
		{"重なり（2.25.2 より後の版）", &pgconn.PgError{Code: "55P03", Message: concurrent}, true},
		{"ロック待ちの別の誤り", &pgconn.PgError{Code: "55P03", Message: "canceling statement due to lock timeout"}, false},
		{"同じ番号の別の誤り", &pgconn.PgError{Code: "22023", Message: "refresh window too small"}, false},
		{"別の番号", &pgconn.PgError{Code: "42P01", Message: overlap}, false},
		{"DB 以外の誤り", errors.New(overlap), false},
	} {
		if got := isRefreshOverlap(tc.err); got != tc.want {
			t.Errorf("%s: %v のはずが %v", tc.name, tc.want, got)
		}
	}
}

// tempCAGG は、この試験だけの表と連続集計を作ります。slow は 1 行の集計に掛ける時間。
func tempCAGG(t *testing.T, pool *pgxpool.Pool, slow time.Duration) (src, agg string) {
	t.Helper()
	ctx := context.Background()
	src = "dbtest_refresh_" + uuid.NewString()[:8]
	agg = src + "_hourly"
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	t.Cleanup(func() {
		for _, sql := range []string{`DROP TABLE IF EXISTS ` + src + ` CASCADE`, `DROP FUNCTION IF EXISTS ` + src + `_one(int)`} {
			if _, err := pool.Exec(context.Background(), sql); err != nil {
				t.Errorf("片付け: %v", err)
			}
		}
	})
	exec(`CREATE TABLE ` + src + ` (time timestamptz NOT NULL, v int)`)
	exec(`SELECT create_hypertable($1::regclass, 'time')`, src)
	one := `1`
	if slow > 0 {
		exec(fmt.Sprintf(`CREATE FUNCTION %s_one(int) RETURNS int LANGUAGE plpgsql IMMUTABLE AS
			$$ BEGIN PERFORM pg_sleep(%f); RETURN 1; END $$`, src, slow.Seconds()))
		one = src + `_one(v)`
	}
	exec(`CREATE MATERIALIZED VIEW ` + agg + ` WITH (timescaledb.continuous, timescaledb.materialized_only = true) AS
		SELECT time_bucket('1 hour', time) AS bucket, sum(` + one + `) AS n FROM ` + src + ` GROUP BY 1 WITH NO DATA`)
	return src, agg
}

// 別の更新が同じ範囲を処理しているあいだは待ち、終わったら更新し直すこと。
// 下の並走の試験では重なりのエラーが出ない回があるので、ここでは必ず起こす:
// 1 行に 2 秒かかる集計を走らせ、その最中に同じ範囲へ行を足す。
//
// 以前は「処理中の範囲」の表に行を置いて起こしていたが、2.25.2 より後の版は
// その表を重なりの判定に使わないので、起こせなかった（2.32.1 で実測）。
func TestRefreshRetriesUntilTheOtherRefreshFinishes(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL が無い")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	src, agg := tempCAGG(t, pool, 2*time.Second)

	at := time.Now().UTC().Truncate(time.Hour).Add(-48*time.Hour + time.Minute)
	until := time.Now().UTC().Truncate(time.Hour)
	insert := func() {
		t.Helper()
		if _, err := pool.Exec(ctx, `INSERT INTO `+src+` VALUES ($1, 1)`, at); err != nil {
			t.Fatal(err)
		}
	}
	refresh := func() error {
		_, err := pool.Exec(ctx, `CALL refresh_continuous_aggregate($1::regclass, NULL, $2::timestamptz)`, agg, until)
		return err
	}
	// 無効化の記録が付くのは、一度更新した範囲だけ。
	if err := RefreshCAGG(ctx, pool, agg, nil, until); err != nil {
		t.Fatal(err)
	}
	insert()

	other := make(chan error, 1)
	go func() { other <- refresh() }()
	var otherErr error
	joined := false
	join := func() {
		if !joined {
			otherErr, joined = <-other, true
		}
	}
	t.Cleanup(join) // 表を消す前に、並走の更新を終わらせる

	for deadline := time.Now().Add(20 * time.Second); ; {
		var working int
		// 集計に入ったことは、行ごとの待ち（pg_sleep）で見る。版によらない。
		if err := pool.QueryRow(ctx, `
			SELECT count(*) FROM pg_stat_activity
			 WHERE datname = current_database() AND wait_event = 'PgSleep' AND query LIKE 'CALL refresh%'`).Scan(&working); err != nil {
			t.Fatal(err)
		}
		if working > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("並走の更新が集計に入りません")
		}
		time.Sleep(20 * time.Millisecond)
	}
	insert()
	// 前提の確認: 直に更新すると、いま重なりのエラーになる。
	if err := refresh(); !isRefreshOverlap(err) {
		t.Fatalf("重なりを起こせていません（エラーの形が変わった可能性）: %v", err)
	}
	if err := RefreshCAGG(ctx, pool, agg, nil, until); err != nil {
		t.Errorf("重なりが解けた後も更新できません: %v", err)
	}
	if join(); otherErr != nil {
		t.Errorf("並走の更新: %v", otherErr)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT COALESCE(sum(n), 0) FROM `+agg).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("集計は 2 件のはずが %d 件", n)
	}
}

// 定期ジョブを走らせ続けた横で更新しても、失敗せず、返った時点で入れた行が読めること。
// 専用の表で測るので、他の試験の集計には触らない。
func TestRefreshSurvivesTheScheduledJob(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL が無い")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	src, agg := tempCAGG(t, pool, 0)
	var job int
	if err := pool.QueryRow(ctx, `SELECT add_continuous_aggregate_policy($1::regclass,
		start_offset => INTERVAL '31 days', end_offset => INTERVAL '1 hour',
		schedule_interval => INTERVAL '1 hour')`, agg).Scan(&job); err != nil {
		t.Fatal(err)
	}

	// ジョブと同じ処理を別の接続で回し続ける。
	jobCtx, stop := context.WithCancel(ctx)
	done := make(chan int)
	go func() {
		runs := 0
		for jobCtx.Err() == nil {
			// 途中で切ると処理中の範囲が残るので、1 回ごとに最後まで走らせる。
			if _, err := pool.Exec(ctx, `CALL run_job($1)`, job); err == nil {
				runs++
			}
		}
		done <- runs
	}()

	const rounds = 80
	at := time.Now().UTC().Add(-48 * time.Hour)
	var failed error
	missing := 0
	for i := 1; i <= rounds && failed == nil; i++ {
		if _, failed = pool.Exec(ctx, `INSERT INTO `+src+` VALUES ($1, $2)`, at, i); failed != nil {
			break
		}
		if failed = RefreshCAGG(ctx, pool, agg, nil, time.Now().UTC().Truncate(time.Hour)); failed != nil {
			break
		}
		var n int
		if failed = pool.QueryRow(ctx, `SELECT COALESCE(sum(n), 0) FROM `+agg).Scan(&n); failed == nil && n != i {
			missing++
		}
	}
	stop()
	runs := <-done
	if failed != nil {
		t.Fatalf("ジョブと重なって失敗しました: %v", failed)
	}
	if missing > 0 {
		t.Errorf("%d 回のうち %d 回、更新が返った時点で集計に入っていません", rounds, missing)
	}
	if runs == 0 {
		t.Error("定期ジョブが 1 回も走っていません（重なりを測れていない）")
	}
}
