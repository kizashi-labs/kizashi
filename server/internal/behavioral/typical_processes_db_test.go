package behavioral

import (
	"context"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/store/dbtest"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ─── 典型プロセスを事前集計から（台帳 P4-40 の続き、migration 591） ────────
//
// TEST_DATABASE_URL が無ければ skip する（hsPool）。**skip は「通った」ではない。**

func tpEvents(t *testing.T, pool *pgxpool.Pool, agentID, tenant, name string, at time.Time, n int) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), `
		INSERT INTO events_raw (time, agent_id, event_type, raw_data, tenant_id)
		SELECT $2::timestamptz + make_interval(secs => i), $1::uuid, 'process',
		       jsonb_build_object('process_name', $4::text), NULLIF($5::text, '')::uuid
		  FROM generate_series(0, $3::int - 1) AS i`, agentID, at, n, name, tenant); err != nil {
		t.Fatalf("events_raw の seed: %v", err)
	}
}

func tpRefresh(t *testing.T, pool *pgxpool.Pool, from, to time.Time) {
	t.Helper()
	if err := dbtest.RefreshCAGG(context.Background(), pool, "events_process_name_hourly", from, to); err != nil {
		t.Fatalf("refresh: %v", err)
	}
}

func tpCounts(t *testing.T, pool *pgxpool.Pool, tenant string, s hourlySplit, agentID string) []ProcessCount {
	t.Helper()
	ctx := context.Background()
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `SELECT set_config('app.tenant_id', $1, false)`, tenant); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = conn.Exec(ctx, `SELECT set_config('app.tenant_id', 'system', false)`) }()
	rows, err := conn.Query(ctx, topProcessesSQL(s), append(hourlyArgs(agentID, s), typicalProcessLimit)...)
	if err != nil {
		t.Fatalf("topProcessesSQL(useCAGG=%v): %v", s.useCAGG, err)
	}
	defer rows.Close()
	var out []ProcessCount
	for rows.Next() {
		var pc ProcessCount
		if err := rows.Scan(&pc.Name, &pc.Count); err != nil {
			t.Fatal(err)
		}
		out = append(out, pc)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// 3 分割で数えた上位プロセスが、events だけで数えたのと同じであること。
//
// ★窓の先頭のバケットには窓の外（先頭の 1 分前）のイベントも入れる。
// ★別テナントの行も同じ端末に入れ、テナントを名乗ったときに CAGG から
// 混ざらないことも見る（events は RLS ビュー、CAGG は events_raw から作る）。
// ★上位 50 件の境目を跨ぐよう 60 種類入れ、同数のものも作る。
func TestTopProcessesSplitAgreesWithRawEvents(t *testing.T) {
	pool := hsPool(t)
	ctx := context.Background()
	agent := hsAgent(t, pool)
	const tenantA = "00000000-0000-0000-0000-000000000001"
	const tenantB = "00000000-0000-0000-0000-0000000000b2"

	now := time.Now().UTC()
	since := now.AddDate(0, 0, -30)
	// 窓の外（なるべく同じバケット）。1 秒に 1 件ずつ置くので、500 件の最後が since の
	// 1 秒前になるように置く（以前は since の 1 分前からで、440 件が窓の中に入っていた）。
	tpEvents(t, pool, agent, "", "outside.exe", since.Add(-501*time.Second), 500)
	tpEvents(t, pool, agent, "", "edge.exe", since.Add(time.Second), 9) // 端数
	for i := 0; i < 60; i++ {
		name := string(rune('a'+i%26)) + string(rune('a'+i/26)) + ".exe"
		at := now.AddDate(0, 0, -(1 + i%25)).Truncate(time.Hour).Add(-5 * time.Hour)
		tpEvents(t, pool, agent, tenantA, name, at, 3+i%7) // 同数が多い
	}
	tpEvents(t, pool, agent, tenantB, "other-tenant.exe", now.AddDate(0, 0, -3), 400)
	// 透かしは「最後にデータがあった時間帯」なので直近にも実体化される分を置く。
	tpEvents(t, pool, agent, tenantA, "sh", now.Truncate(time.Hour).Add(-90*time.Minute), 17)
	tpEvents(t, pool, agent, tenantA, "sh", now.Add(-2*time.Minute), 13) // 尻尾（未実体化）

	tpRefresh(t, pool, now.AddDate(0, 0, -31), now.Truncate(time.Hour))

	split, err := planProcessNames(ctx, pool, now, since)
	if err != nil {
		t.Fatal(err)
	}
	if !split.useCAGG {
		t.Fatalf("CAGG を使っていません（試験が events 同士を比べています）: %+v", split)
	}
	raw := hourlySplit{windowStart: since}

	for _, tenant := range []string{"system", tenantA, tenantB} {
		got := tpCounts(t, pool, tenant, split, agent)
		want := tpCounts(t, pool, tenant, raw, agent)
		if len(want) == 0 {
			t.Fatalf("%s: events で 0 件（seed が届いていません）", tenant)
		}
		if len(got) != len(want) {
			t.Errorf("%s: 件数 3 分割 %d / events %d", tenant, len(got), len(want))
			continue
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("%s: %d 番目 3 分割 %+v / events %+v", tenant, i, got[i], want[i])
			}
		}
	}

	// 名乗ったテナントの外は混ざらない（CAGG 側の絞り込みが効いている）。
	for _, pc := range tpCounts(t, pool, tenantA, split, agent) {
		if pc.Name == "other-tenant.exe" {
			t.Errorf("テナント A を名乗ったのに B のプロセスが出ました: %+v", pc)
		}
	}
}
