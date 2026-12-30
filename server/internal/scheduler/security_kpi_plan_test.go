package scheduler

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ★**平均初動対応時間の KPI が alerts を全部読む形に戻らないことを留めます**
// （台帳 P4-41）。
//
// この KPI は過去 7 日に解決したアラートだけを数えますが、resolved_at に索引が
// 無かった間は、呼ぶたびに alerts を全部読んでいました（検証 EC2 で read 15 万
// ブロック。api の起動直後はベースライン再構築と I/O を取り合って 1 回 1〜2 分）。
// **遅くなるだけで値は正しく、何も赤くならない**ので、計画の形をここで見ます。
//
// 実際の文（defaultKPISpecs の valueQuery）を、本番と同じく edr_app で
// 全テナント（system）を名乗って EXPLAIN します。`enable_seqscan` を切り、
// 「索引で答えるならどの索引か」を問います。部分索引 idx_alerts_resolved_at
// （migration 590）が無いか、文が resolved_at の範囲で絞らなくなると、別の索引を
// 丸ごと走査する形になってこの試験が赤になります。
//
// 表の大きさで答えが揺れないよう、古い解決済みの行を 1,000 行・直近の行を
// 10 行入れて VACUUM ANALYZE してから問います（P4-39 ③の試験と同じ作法）。
// UNION ALL の型の無いリテラルは text に解決されるので、tenant_id は ::uuid を
// 明示します（付けないと INSERT が型の不一致で落ち、計画まで届きません）。
func TestMeanResponseKPIReadsOnlyRecentlyResolvedAlerts(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping DB integration tests")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("接続できません: %v", err)
	}
	t.Cleanup(pool.Close)

	var query string
	for _, s := range defaultKPISpecs {
		if s.name == "平均初動対応時間" {
			query = s.valueQuery
		}
	}
	if query == "" {
		t.Fatal("defaultKPISpecs に「平均初動対応時間」がありません。名前を変えたならこの試験も合わせること")
	}

	mark := "kpi-plan-probe-" + uuid.NewString()[:8]
	if _, err := pool.Exec(ctx, `
		INSERT INTO alerts (severity, status, title, tenant_id, created_at, resolved_at)
		SELECT 3, 'resolved', $1::text, '00000000-0000-0000-0000-000000000001'::uuid,
		       NOW() - make_interval(days => 30 + g % 60, hours => 2),
		       NOW() - make_interval(days => 30 + g % 60)
		FROM generate_series(1, 1000) g
		UNION ALL
		SELECT 3, 'resolved', $1::text, '00000000-0000-0000-0000-000000000001'::uuid,
		       NOW() - make_interval(days => g % 5, hours => 3),
		       NOW() - make_interval(days => g % 5)
		FROM generate_series(1, 10) g`, mark); err != nil {
		t.Fatalf("行を入れられません: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM alerts WHERE title = $1`, mark)
	})
	if _, err := pool.Exec(ctx, `VACUUM (ANALYZE) alerts`); err != nil {
		t.Fatalf("VACUUM: %v", err)
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	for _, s := range []string{
		`SET LOCAL ROLE edr_app`,
		`SET LOCAL enable_seqscan = off`,
	} {
		if _, err := tx.Exec(ctx, s); err != nil {
			t.Fatalf("%s: %v（edr_app が無いなら migration 325 が未適用）", s, err)
		}
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', 'system', true)`); err != nil {
		t.Fatalf("全テナントを名乗れません: %v", err)
	}

	rows, err := tx.Query(ctx, `EXPLAIN `+query)
	if err != nil {
		t.Fatalf("EXPLAIN: %v", err)
	}
	var plan strings.Builder
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatalf("scan: %v", err)
		}
		plan.WriteString(line)
		plan.WriteByte('\n')
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows: %v", err)
	}

	const want = "idx_alerts_resolved_at"
	if !strings.Contains(plan.String(), want) {
		t.Fatalf("平均初動対応時間の KPI が部分索引 %s で答えていません。\n"+
			"文が resolved_at の範囲で絞らなくなったか、索引（migration 590）が無い。"+
			"そのままだと呼ぶたびに alerts（検証 EC2 で 1.2 GB）を全部読みます。\n計画:\n%s",
			want, plan.String())
	}
}
