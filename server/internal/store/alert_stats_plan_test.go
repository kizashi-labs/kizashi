package store

import (
	"context"
	"strings"
	"testing"
)

// ★**ダッシュボードのアラート集計が alerts を全部読む形に戻らないことを留めます**
// （台帳 P4-39 ③）。
//
// AlertStats の文は、索引 idx_alerts_stats_cover（migration 589）だけで答えられる
// とき Index Only Scan になり、alerts のヒープを読みません。文が読む列が 1 つでも
// 索引から外れると、プランナは黙って表を全部読む形に戻ります。2026-11-20 に
// 退役端末の除外（agent_id）を足したときがそうで、12-10 の検証 EC2 では 1 回
// 37.7 秒（冷えた状態・read 152,090 ブロック）、alerts の読みの 83% になって
// いました。**遅くなるだけで何も赤くならない**ので、計画の形をここで見ます。
//
// edr_app でテナントを名乗って EXPLAIN します。所有者ロールのままだと RLS が
// 掛からず、ポリシーの述語が読む tenant_id が索引に無くても通ってしまいます。
//
// 「この索引だけで答えられるか」だけを問います。alerts の他の索引を取引の中で
// 使えないことにし（pg_index.indisvalid。ROLLBACK で戻り、他の接続からは見えない）、
// `enable_seqscan` と `enable_bitmapscan` も切る。文が読む列が全部この索引に
// あれば Index Only Scan、1 つでも無ければ表を読む形しか残りません。
//
// ★**他の索引と費用で競わせないこと。** 以前は 1,000 行入れて VACUUM ANALYZE し、
// プランナがこの索引を選ぶかを見ていました。それでは中身が同じでも落ちます
// （2026-12-29、同じ内容の 2 回の CI で片方だけ赤）。2026-12-30 に手元の
// TimescaleDB 2.25.2 で再現した条件は 2 つ:
//
//	他の接続がスナップショットを握っている   VACUUM しても可視のページが 0 のまま
//	同じ表に行を入れて消した後の 2 回目       可視 16/16 ページでも別の索引が選ばれた
//
// どちらも idx_alerts_severity_status の Index Scan になりました。
func TestAlertStatsAnswersFromTheCoveringIndex(t *testing.T) {
	pool := rlsPool(t)
	ctx := context.Background()

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	const index = "idx_alerts_stats_cover"
	// SET ROLE より前に打つ（カタログを書けるのは所有者のスーパーユーザだけ）。
	if _, err := tx.Exec(ctx, `
		UPDATE pg_index SET indisvalid = false
		 WHERE indrelid = 'public.alerts'::regclass
		   AND indexrelid <> $1::text::regclass`, index); err != nil {
		t.Fatalf("%s 以外の索引を外せません: %v（索引が無いなら migration 589 が未適用）", index, err)
	}

	for _, s := range []string{
		`SET LOCAL ROLE edr_app`,
		`SET LOCAL enable_seqscan = off`,
		`SET LOCAL enable_bitmapscan = off`,
	} {
		if _, err := tx.Exec(ctx, s); err != nil {
			t.Fatalf("%s: %v（edr_app が無いなら migration 325 が未適用）", s, err)
		}
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`,
		"00000000-0000-0000-0000-000000000001"); err != nil {
		t.Fatalf("テナントを名乗れません: %v", err)
	}

	rows, err := tx.Query(ctx, `EXPLAIN `+alertStatsQuery)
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

	const want = "Index Only Scan using " + index + " on alerts"
	if !strings.Contains(plan.String(), want) {
		t.Fatalf("AlertStats の文が索引だけで答えていません（%q がありません）。\n"+
			"文が新しい列を読むようになったなら、migration で idx_alerts_stats_cover の "+
			"INCLUDE にその列を足すこと。そうしないと alerts（検証 EC2 で 1.2 GB）を "+
			"呼ぶたびに全部読みます。\n計画:\n%s", want, plan.String())
	}
}
