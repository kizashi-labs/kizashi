package dbtest

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestOnlyTheOverlapIsRetried(t *testing.T) {
	overlap := `materialization range [a, b) overlaps with existing range [a, b) in materialization_ranges table for continuous aggregate "public"."x"`
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"重なり", &pgconn.PgError{Code: "22023", Message: overlap}, true},
		{"同じ番号の別の誤り", &pgconn.PgError{Code: "22023", Message: "refresh window too small"}, false},
		{"別の番号", &pgconn.PgError{Code: "42P01", Message: overlap}, false},
		{"DB 以外の誤り", errors.New(overlap), false},
	} {
		if got := isRefreshOverlap(tc.err); got != tc.want {
			t.Errorf("%s: %v のはずが %v", tc.name, tc.want, got)
		}
	}
}

// tempCAGG は、この試験だけの表と連続集計を作ります。
func tempCAGG(t *testing.T, pool *pgxpool.Pool) (src, agg string) {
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
		if _, err := pool.Exec(context.Background(), `DROP TABLE IF EXISTS `+src+` CASCADE`); err != nil {
			t.Errorf("片付け: %v", err)
		}
	})
	exec(`CREATE TABLE ` + src + ` (time timestamptz NOT NULL, v int)`)
	exec(`SELECT create_hypertable($1::regclass, 'time')`, src)
	exec(`CREATE MATERIALIZED VIEW ` + agg + ` WITH (timescaledb.continuous, timescaledb.materialized_only = true) AS
		SELECT time_bucket('1 hour', time) AS bucket, count(*) AS n FROM ` + src + ` GROUP BY 1 WITH NO DATA`)
	return src, agg
}

// 別の更新が同じ範囲を処理しているあいだは待ち、終わったら更新し直すこと。
// 下の並走の試験では重なりのエラーが出ない回があるので、範囲を置いて必ず起こす。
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
	src, agg := tempCAGG(t, pool)

	hour := time.Now().UTC().Truncate(time.Hour).Add(-48 * time.Hour)
	until := time.Now().UTC().Truncate(time.Hour)
	// 無効化の記録が付くのは、一度更新した範囲だけ。
	if err := RefreshCAGG(ctx, pool, agg, nil, until); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO `+src+` VALUES ($1, 1)`, hour.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO _timescaledb_catalog.continuous_aggs_materialization_ranges
		SELECT mat_hypertable_id, $2, $3 FROM _timescaledb_catalog.continuous_agg WHERE user_view_name = $1`,
		agg, hour.UnixMicro(), hour.Add(time.Hour).UnixMicro()); err != nil {
		t.Fatal(err)
	}
	// 前提の確認: 直に更新すると、いま重なりのエラーになる。
	if _, err := pool.Exec(ctx, `CALL refresh_continuous_aggregate($1::regclass, NULL, $2::timestamptz)`, agg, until); !isRefreshOverlap(err) {
		t.Fatalf("重なりを起こせていません（エラーの形が変わった可能性）: %v", err)
	}

	freed := make(chan error, 1)
	time.AfterFunc(300*time.Millisecond, func() {
		_, err := pool.Exec(ctx, `
			DELETE FROM _timescaledb_catalog.continuous_aggs_materialization_ranges
			 WHERE materialization_id = (SELECT mat_hypertable_id FROM _timescaledb_catalog.continuous_agg WHERE user_view_name = $1)`, agg)
		freed <- err
	})
	if err := RefreshCAGG(ctx, pool, agg, nil, until); err != nil {
		t.Errorf("重なりが解けた後も更新できません: %v", err)
	}
	if err := <-freed; err != nil {
		t.Fatal(err)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT COALESCE(sum(n), 0) FROM `+agg).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("集計は 1 件のはずが %d 件", n)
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

	src, agg := tempCAGG(t, pool)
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
