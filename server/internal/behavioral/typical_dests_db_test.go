package behavioral

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/store/dbtest"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ─── 典型的な通信先を事前集計から（台帳 P4-40 の続き、migration 592） ────────
//
// TEST_DATABASE_URL が無ければ skip する（hsPool）。**skip は「通った」ではない。**

type tdDest struct {
	host, port, proto string
	n                 int64
}

func tdEvents(t *testing.T, pool *pgxpool.Pool, agentID, tenant string, at time.Time, n int, raw map[string]string) {
	t.Helper()
	b := "{"
	first := true
	for k, v := range raw {
		if !first {
			b += ","
		}
		first = false
		b += fmt.Sprintf("%q:%q", k, v)
	}
	b += "}"
	if _, err := pool.Exec(context.Background(), `
		INSERT INTO events_raw (time, agent_id, event_type, raw_data, tenant_id)
		SELECT $2::timestamptz + make_interval(secs => i), $1::uuid, 'network',
		       $4::jsonb, NULLIF($5::text, '')::uuid
		  FROM generate_series(0, $3::int - 1) AS i`, agentID, at, n, b, tenant); err != nil {
		t.Fatalf("events_raw の seed: %v", err)
	}
}

func tdCounts(t *testing.T, pool *pgxpool.Pool, tenant string, s hourlySplit, agentID string) []tdDest {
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
	rows, err := conn.Query(ctx, typicalDestsSQL(s), hourlyArgs(agentID, s)...)
	if err != nil {
		t.Fatalf("typicalDestsSQL(useCAGG=%v): %v", s.useCAGG, err)
	}
	defer rows.Close()
	var out []tdDest
	for rows.Next() {
		var d tdDest
		if err := rows.Scan(&d.host, &d.port, &d.proto, &d.n); err != nil {
			t.Fatal(err)
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// 3 分割で数えた上位の通信先が、events だけで数えたのと同じであること。
//
// ★宛先の分からない接続（`::`・空・0.0.0.0・ポート 0・ポート欠落）も入れる。
// CAGG 側の除外の式が問い合わせ側とずれていればここで数が変わる。
// ★プロトコルは空・小文字・欠落を混ぜる（正規化の式が同じかを見る）。
// ★窓の外・端数・未実体化の尻尾・別テナントの行・上位 30 件の境目を跨ぐ 40 組。
func TestTypicalDestsSplitAgreesWithRawEvents(t *testing.T) {
	pool := hsPool(t)
	e := NewEngine(pool)
	ctx := context.Background()
	agent := hsAgent(t, pool)
	const tenantA = "00000000-0000-0000-0000-000000000001"
	const tenantB = "00000000-0000-0000-0000-0000000000b2"

	now := time.Now().UTC()
	since := now.AddDate(0, 0, -30)
	dst := func(ip, port, proto string) map[string]string {
		m := map[string]string{"dst_ip": ip, "dst_port": port}
		if proto != "-" {
			m["protocol"] = proto
		}
		return m
	}
	// 窓の外。1 秒に 1 件ずつ置くので、500 件の最後が since の 1 秒前になるように置く
	// （以前は since の 1 分前から置いていて、440 件が窓の中に入っていた）。
	tdEvents(t, pool, agent, "", since.Add(-501*time.Second), 500, dst("10.0.0.1", "443", "tcp"))
	tdEvents(t, pool, agent, "", since.Add(time.Second), 9, dst("10.0.0.2", "443", "")) // 端数
	for i := 0; i < 40; i++ {
		at := now.AddDate(0, 0, -(1 + i%25)).Truncate(time.Hour).Add(-5 * time.Hour)
		proto := []string{"tcp", "UDP", "", "-"}[i%4]
		tdEvents(t, pool, agent, tenantA, at, 3+i%5, dst(fmt.Sprintf("192.0.2.%d", i%13), fmt.Sprint(1000+i%3), proto))
	}
	// 宛先の分からない接続（どちらの数え方でも外れること）
	for _, d := range []map[string]string{
		dst("::", "443", "tcp"), dst("", "443", "tcp"), dst("0.0.0.0", "53", "udp"),
		dst("10.9.9.9", "0", "tcp"), dst("10.9.9.9", "", "tcp"), {"dst_ip": "10.9.9.8"},
	} {
		tdEvents(t, pool, agent, tenantA, now.AddDate(0, 0, -2), 600, d)
	}
	tdEvents(t, pool, agent, tenantB, now.AddDate(0, 0, -3), 400, dst("203.0.113.9", "22", "tcp"))
	// 透かしは「最後にデータがあった時間帯」なので直近にも実体化される分を置く。
	tdEvents(t, pool, agent, tenantA, now.Truncate(time.Hour).Add(-90*time.Minute), 17, dst("192.0.2.1", "1000", "tcp"))
	tdEvents(t, pool, agent, tenantA, now.Add(-2*time.Minute), 13, dst("192.0.2.1", "1000", "TCP")) // 尻尾

	if err := dbtest.RefreshCAGG(ctx, pool, "events_network_dest_hourly", now.AddDate(0, 0, -31), now.Truncate(time.Hour)); err != nil {
		t.Fatalf("refresh: %v", err)
	}

	split, err := e.planDests(ctx, now, since)
	if err != nil {
		t.Fatal(err)
	}
	if !split.useCAGG {
		t.Fatalf("CAGG を使っていません（試験が events 同士を比べています）: %+v", split)
	}
	raw := hourlySplit{windowStart: since}

	for _, tenant := range []string{"system", tenantA, tenantB} {
		got := tdCounts(t, pool, tenant, split, agent)
		want := tdCounts(t, pool, tenant, raw, agent)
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

	for _, d := range tdCounts(t, pool, tenantA, split, agent) {
		if d.host == "203.0.113.9" {
			t.Errorf("テナント A を名乗ったのに B の宛先が出ました: %+v", d)
		}
		if d.host == "::" || d.host == "" || d.host == "0.0.0.0" || d.port == "0" || d.port == "" {
			t.Errorf("宛先の分からない接続が出ました: %+v", d)
		}
	}
}
