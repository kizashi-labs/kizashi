package behavioral

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/store/dbtest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ─── 窓の割り方を実 DB で（台帳 P4-40） ─────────────────────────────
//
// TEST_DATABASE_URL が無ければ skip する。**skip は「通った」ではない。**
//
// events は RLS ビュー（469）なので、名乗らない接続は 1 行も読めない。
// 再構築（BaselineRebuilder）は全テナントで動くので、ここも 'system' を名乗る。
// events_hourly は materialized_only なので、試験の中で refresh を呼ぶ。

func hsPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping events_hourly split tests")
	}
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, `SELECT set_config('app.tenant_id', 'system', false)`)
		return err
	}
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func hsAgent(t *testing.T, pool *pgxpool.Pool) string {
	t.Helper()
	id := uuid.NewString()
	if _, err := pool.Exec(context.Background(),
		`INSERT INTO agents (id, hostname, os_type, status, last_seen)
		 VALUES ($1::uuid, $2, 'windows', 'online', now())`, id, "p440-"+id[:8]); err != nil {
		t.Fatalf("agents の seed: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM events_raw WHERE agent_id = $1::uuid`, id)
		_, _ = pool.Exec(context.Background(), `DELETE FROM agents WHERE id = $1::uuid`, id)
	})
	return id
}

// hsEvents は at から 1 秒刻みで n 件入れる。
func hsEvents(t *testing.T, pool *pgxpool.Pool, agentID string, at time.Time, n int) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), `
		INSERT INTO events_raw (time, agent_id, event_type, raw_data)
		SELECT $2::timestamptz + make_interval(secs => i), $1::uuid, 'process', '{}'::jsonb
		  FROM generate_series(0, $3::int - 1) AS i`, agentID, at, n); err != nil {
		t.Fatalf("events_raw の seed: %v", err)
	}
}

func hsRefresh(t *testing.T, pool *pgxpool.Pool, from, to time.Time) {
	t.Helper()
	if err := dbtest.RefreshCAGG(context.Background(), pool, "events_hourly", from, to); err != nil {
		t.Fatalf("refresh: %v", err)
	}
}

// 3 分割で数えた件数・日数・曜日×時刻が、events だけで数えたのと同じであること。
//
// ★窓の先頭のバケットには、窓の外（先頭の 1 分前）のイベントも入れておく。
// `bucket >= 窓の先頭` で切ったり、そのバケットを丸ごと CAGG から取ったりすると
// ここで数がずれる。
func TestHourlySplitAgreesWithRawEvents(t *testing.T) {
	pool := hsPool(t)
	e := NewEngine(pool)
	ctx := context.Background()
	agent := hsAgent(t, pool)

	now := time.Now().UTC()
	for _, days := range []int{30, 7} {
		since := now.AddDate(0, 0, -days)
		hsEvents(t, pool, agent, since.Add(-time.Minute), 7) // 窓の外（同じバケット）
		hsEvents(t, pool, agent, since.Add(time.Second), 11) // 端数
	}
	for _, d := range []int{25, 12, 3, 1} { // 真ん中（CAGG）
		hsEvents(t, pool, agent, now.AddDate(0, 0, -d).Truncate(time.Hour).Add(-5*time.Hour), 40)
	}
	// 透かし（max(bucket)+1h）は「最後にデータがあった時間帯」なので、直近にも
	// 実体化される分を置く（本番は端末が常に喋っている）。
	hsEvents(t, pool, agent, now.Truncate(time.Hour).Add(-90*time.Minute), 17)
	hsEvents(t, pool, agent, now.Add(-2*time.Minute), 13) // 尻尾（未実体化）

	hsRefresh(t, pool, now.AddDate(0, 0, -31), now.Truncate(time.Hour))

	for _, days := range []int{30, 7} {
		since := now.AddDate(0, 0, -days)
		split, err := e.planHourly(ctx, now, since)
		if err != nil {
			t.Fatal(err)
		}
		if !split.useCAGG {
			t.Fatalf("%d 日窓: CAGG を使っていません（試験が events 同士を比べています）: %+v", days, split)
		}
		raw := hourlySplit{windowStart: since}

		var gotN, wantN int64
		var gotD, wantD int
		if err := pool.QueryRow(ctx, activityTotalsSQL(split), hourlyArgs(agent, split)...).Scan(&gotN, &gotD); err != nil {
			t.Fatalf("3 分割: %v", err)
		}
		if err := pool.QueryRow(ctx, activityTotalsSQL(raw), hourlyArgs(agent, raw)...).Scan(&wantN, &wantD); err != nil {
			t.Fatalf("events だけ: %v", err)
		}
		if gotN != wantN || gotD != wantD {
			t.Errorf("%d 日窓: 3 分割 = %d 件 / %d 日、events = %d 件 / %d 日", days, gotN, gotD, wantN, wantD)
		}

		got := hsHeat(t, pool, heatmapSQL(split), hourlyArgs(agent, split))
		want := hsHeat(t, pool, heatmapSQL(raw), hourlyArgs(agent, raw))
		if len(got) != len(want) {
			t.Errorf("%d 日窓: 曜日×時刻のマス数 3 分割 %d / events %d", days, len(got), len(want))
		}
		for k, w := range want {
			if got[k] != w {
				t.Errorf("%d 日窓: 曜日×時刻 %v: 3 分割 %d / events %d", days, k, got[k], w)
			}
		}
	}
}

func hsHeat(t *testing.T, pool *pgxpool.Pool, q string, args []any) map[[2]int]int64 {
	t.Helper()
	rows, err := pool.Query(context.Background(), q, args...)
	if err != nil {
		t.Fatalf("heatmap: %v", err)
	}
	defer rows.Close()
	out := map[[2]int]int64{}
	for rows.Next() {
		var dow, hr int
		var n int64
		if err := rows.Scan(&dow, &hr, &n); err != nil {
			t.Fatalf("heatmap scan: %v", err)
		}
		out[[2]int{dow, hr}] = n
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("heatmap rows: %v", err)
	}
	return out
}

// 3 日より古い時刻で後から届いた分は CAGG に入らない。学習不足に見える端末だけ
// events で数え直して、大きい方を採る（detection の baselineConfidence と同じ）。
func TestEnrichedActivityRecountsWhenLearning(t *testing.T) {
	pool := hsPool(t)
	ctx := context.Background()
	agent := hsAgent(t, pool)

	now := time.Now().UTC()
	since := now.AddDate(0, 0, -30)
	// 量は足りていて、広さ（日数）が足りない端末。信頼度は日数で決まる。
	for _, at := range []time.Time{
		now.AddDate(0, 0, -20).Truncate(time.Hour),
		now.AddDate(0, 0, -10).Truncate(time.Hour),
		now.Truncate(time.Hour).Add(-4 * time.Hour), // 透かしを新しく保つ
	} {
		hsEvents(t, pool, agent, at, 10000)
	}
	hsRefresh(t, pool, now.AddDate(0, 0, -31), now.Truncate(time.Hour))
	// 実体化された後で、5 日前の時刻のイベントが届く（オフラインからの再接続）。
	// refresh が見直すのは直近 3 日なので、本番ではこの分は CAGG に入らないまま。
	const late = 300
	hsEvents(t, pool, agent, now.AddDate(0, 0, -5).Truncate(time.Hour), late)

	raw := hourlySplit{windowStart: since}
	var rawPts int64
	var rawDays int
	if err := pool.QueryRow(ctx, activityTotalsSQL(raw), hourlyArgs(agent, raw)...).Scan(&rawPts, &rawDays); err != nil {
		t.Fatal(err)
	}

	t.Run("数え直して大きい方", func(t *testing.T) {
		e := NewEngine(pool)
		pts, days, err := e.enrichedActivity(ctx, agent, now, since, 30)
		if err != nil {
			t.Fatal(err)
		}
		if pts != rawPts || days != rawDays {
			t.Errorf("= %d 件 / %d 日, want %d 件 / %d 日（遅れて届いた分を events で数え直す）",
				pts, days, rawPts, rawDays)
		}
	})

	t.Run("上がらなかった端末は 24 時間数え直さない", func(t *testing.T) {
		e := NewEngine(pool)
		if s, err := e.planHourly(ctx, now, since); err != nil || !s.useCAGG {
			t.Fatalf("CAGG を使っていません: %+v (err=%v)", s, err)
		}
		e.recordRecount(agent, false, now)
		pts, days, err := e.enrichedActivity(ctx, agent, now, since, 30)
		if err != nil {
			t.Fatal(err)
		}
		if pts != rawPts-late || days != rawDays-1 {
			t.Errorf("= %d 件 / %d 日, want %d 件 / %d 日（CAGG だけの値）", pts, days, rawPts-late, rawDays-1)
		}
	})
}
