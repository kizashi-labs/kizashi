package behavioral

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/store/dbtest"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ─── 典型ディレクトリを事前集計から（台帳 P4-40 の続き、migration 593） ──────
//
// TEST_DATABASE_URL が無ければ skip する（hsPool）。**skip は「通った」ではない。**

func tdirEvents(t *testing.T, pool *pgxpool.Pool, agentID, tenant string, at time.Time, n int, path *string) {
	t.Helper()
	raw := `{}`
	if path != nil {
		raw = fmt.Sprintf(`{"path":%q}`, *path)
	}
	if _, err := pool.Exec(context.Background(), `
		INSERT INTO events_raw (time, agent_id, event_type, raw_data, tenant_id)
		SELECT $2::timestamptz + make_interval(secs => i), $1::uuid, 'file',
		       $4::jsonb, NULLIF($5::text, '')::uuid
		  FROM generate_series(0, $3::int - 1) AS i`, agentID, at, n, raw, tenant); err != nil {
		t.Fatalf("events_raw の seed: %v", err)
	}
}

func tdirList(t *testing.T, pool *pgxpool.Pool, tenant string, s hourlySplit, agentID string) []string {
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
	rows, err := conn.Query(ctx, typicalDirsSQL(s), hourlyArgs(agentID, s)...)
	if err != nil {
		t.Fatalf("typicalDirsSQL(useCAGG=%v): %v", s.useCAGG, err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			t.Fatal(err)
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// 3 分割で数えた上位 20 のディレクトリが、events だけで数えたのと同じであること。
//
// ★Windows の区切り・ディレクトリ部分の無いパス・path の無い行を混ぜる（CAGG 側の
// 切り出しの式と除外が問い合わせ側とずれていればここで順位が変わる）。
// ★窓の外・端数・未実体化の尻尾・別テナントの行・上位 20 件の境目を跨ぐ 30 個。
// ★尻尾と端数で順位が入れ替わる形にする（CAGG 部分だけでは順位が決まらない）。
func TestTypicalDirsSplitAgreesWithRawEvents(t *testing.T) {
	pool := hsPool(t)
	e := NewEngine(pool)
	ctx := context.Background()
	agent := hsAgent(t, pool)
	const tenantA = "00000000-0000-0000-0000-000000000001"
	const tenantB = "00000000-0000-0000-0000-0000000000b2"

	now := time.Now().UTC()
	since := now.AddDate(0, 0, -30)
	p := func(s string) *string { return &s }

	// 窓の外。1 秒に 1 件ずつ置くので、500 件の最後が since の 1 秒前になるように置く。
	tdirEvents(t, pool, agent, "", since.Add(-501*time.Second), 500, p("/outside/f"))
	tdirEvents(t, pool, agent, "", since.Add(time.Second), 7, p("/head/f")) // 端数
	for i := 0; i < 30; i++ {
		at := now.AddDate(0, 0, -(1 + i%25)).Truncate(time.Hour).Add(-5 * time.Hour)
		path := fmt.Sprintf("/d%02d/f.txt", i)
		if i%3 == 0 {
			path = fmt.Sprintf(`C:\D%02d\f.txt`, i)
		}
		tdirEvents(t, pool, agent, tenantA, at, 10+i%7, &path)
	}
	// ディレクトリ部分の無いパスと path の無い行（どちらの数え方でも枠を取らない）
	tdirEvents(t, pool, agent, tenantA, now.AddDate(0, 0, -2), 900, p("no-dir"))
	tdirEvents(t, pool, agent, tenantA, now.AddDate(0, 0, -2), 900, nil)
	tdirEvents(t, pool, agent, tenantB, now.AddDate(0, 0, -3), 400, p("/tenant-b/f"))
	// 透かしは「最後にデータがあった時間帯」なので直近にも実体化される分を置く。
	tdirEvents(t, pool, agent, tenantA, now.Truncate(time.Hour).Add(-90*time.Minute), 3, p("/d01/f.txt"))
	tdirEvents(t, pool, agent, tenantA, now.Add(-2*time.Minute), 30, p("/tail/f")) // 尻尾

	if err := dbtest.RefreshCAGG(ctx, pool, "events_file_dir_hourly", now.AddDate(0, 0, -31), now.Truncate(time.Hour)); err != nil {
		t.Fatalf("refresh: %v", err)
	}

	split, err := e.planDirs(ctx, now, since)
	if err != nil {
		t.Fatal(err)
	}
	if !split.useCAGG {
		t.Fatalf("CAGG を使っていません（試験が events 同士を比べています）: %+v", split)
	}
	raw := hourlySplit{windowStart: since}

	for _, tenant := range []string{"system", tenantA, tenantB} {
		got := tdirList(t, pool, tenant, split, agent)
		want := tdirList(t, pool, tenant, raw, agent)
		if len(want) == 0 {
			t.Fatalf("%s: events で 0 件（seed が届いていません）", tenant)
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s: 3 分割 %v\n events %v", tenant, got, want)
		}
	}

	gotA := tdirList(t, pool, tenantA, split, agent)
	if len(gotA) != 20 {
		t.Errorf("テナント A で 20 件ではありません: %d 件 %v", len(gotA), gotA)
	}
	seen := map[string]bool{}
	for _, d := range gotA {
		seen[d] = true
		if d == "/tenant-b/" || d == "/outside/" || d == "" {
			t.Errorf("入るべきでないディレクトリが入りました: %q（%v）", d, gotA)
		}
	}
	// 尻尾（30 回・CAGG に無い）は 1 位、Windows の区切りも切り出せていること。
	if gotA[0] != "/tail/" {
		t.Errorf("尻尾のディレクトリが 1 位ではありません: %v", gotA)
	}
	if !seen[`C:\D00\`] && !seen[`C:\D06\`] && !seen[`C:\D27\`] {
		t.Errorf("Windows の区切りのディレクトリが 1 つも入りません: %v", gotA)
	}
}
