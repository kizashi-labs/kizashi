package handlers

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// イベント画面のタイムライン・ヒートマップを、事前集計
// （events_timeline_hourly、migration 569）から読む。
//
// ★**遅さの中身は I/O だった。**（2026-11-25、検証 EC2、edr_app・テナント設定込み）
//
//	24 時間窓  1 回目 22.0s → 2 回目 0.86s → 3 回目 0.74s
//	 7 日窓   1 回目 13.2s
//
// 計画もロールも関係しない。最新の chunk（3.2GB）が shared_buffers（約 1GB）に
// 収まらず、取り込みに数分で追い出されるので、画面を開くたびに「1 回目」になって
// いた（画面からは 12〜33 秒）。事前集計からなら 7 日ぶんで 6.6ms（同日実測、
// events_hourly で計った値）。
//
// 窓の割り方は UEBA と同じ（ueba_cagg_plan.go）:
//
//	[窓の先頭, 最初の完全なバケット)   実値   ← 端数の時間
//	[最初の完全なバケット, 透かし)     CAGG
//	[透かし, いま]                     実値   ← 未実体化の尻尾
//
// ★**CAGG は加速器であって、正の出どころではない。** 使えない・古いときは
// 実値が窓を丸ごと見る。答えは変わらず遅くなるだけ。

// timelineCAGGEligible — 事前集計を使ってよい問い合わせか。
//
//   - **バケットが 1 時間の倍数であること。** 5m / 15m は CAGG の 1 時間より細かい
//     （窓も 2〜6 時間と短く、実値で 0.5 秒程度）
//   - **UTC からのずれが 1 時間の倍数であること。** CAGG は UTC の正時で切って
//     あるので、UTC+5:30 のような地域では 1 つの CAGG バケットが閲覧者の 2 つの
//     時間にまたがる。足し合わせると別の時間へ数えてしまう（#2114 の Codex の指摘と
//     同じ取り違え）ので、実値から読む
//   - **from / to を指定していないこと。** 3 分割は「窓の終わり＝いま」を前提に
//     している。また CAGG の更新ポリシーは直近 8 日（migration 569 の
//     start_offset）しか作り直さないので、**それより古いバケットは、後から
//     遅れて届いたイベントを永久に取り込まない。** from を 8 日より前に置くと、
//     透かしが新しくても古い部分が少なく数えられる（#2118 の Codex の指摘）。
//     既定の窓は最長 7 日（timelineWindow）で、更新の範囲に収まる
func timelineCAGGEligible(pgInterval string, utcOffsetMin int, customRange bool) bool {
	if customRange || utcOffsetMin%60 != 0 {
		return false
	}
	switch pgInterval {
	case "1 hour", "6 hours", "1 day":
		return true
	}
	return false
}

// timelineCAGGWatermark — 実体化済みの新しい端（透かし）と古い端。
// (nil, nil) は「表は在るが 1 行も実体化されていない」。
func timelineCAGGWatermark(ctx context.Context, pool *pgxpool.Pool) (watermark, oldest *time.Time, err error) {
	err = pool.QueryRow(ctx,
		`/* events timeline: 事前集計の端（新しい側と古い側） */
		 SELECT max(bucket) + INTERVAL '1 hour', min(bucket) FROM events_timeline_hourly`,
	).Scan(&watermark, &oldest)
	return watermark, oldest, err
}

// timelineTenantPredicate — events ビュー（migration 469）と同じ絞り方。
// CAGG は events_raw に作るので RLS が効かない。tenant_id は 569 で
// ビューと同じ COALESCE を通してある。
const timelineTenantPredicate = `(tenant_id::text = current_setting('app.tenant_id', true)
					OR current_setting('app.tenant_id', true) = 'system')`

// timelineQuery — タイムラインの問い合わせと引数。
//
// 引数の順は固定: $1 バケット幅, $2 窓の先頭, $3 窓の終わり, $4 offset（分）。
// CAGG を使うときは $5 HeadEnd, $6 LiveFrom。agent_id は最後。
//
// ★**UseCAGG=false のときは `events_timeline_hourly` を 1 文字も書かない。**
// 範囲が空でも PostgreSQL は関係を解決して権限を見るので、表が無い・権限が無い
// 環境でタイムラインごと落ちる（ueba_network_count.go と同じ理由）。
func timelineQuery(p uebaCAGGPlan, pgInterval string, from, to time.Time, utcOffsetMin int, agentID string) (string, []any) {
	// time_bucket の offset はバケットの境目を後ろへずらす。ローカルの境目は
	// UTC では offset だけ手前なので符号を反転して渡す
	// （検証 EC2、TimescaleDB 2.26.0 で -330 分 → 時の境目が UTC 10:30、日の境目が UTC 18:30）。
	args := []any{pgInterval, from, to, -utcOffsetMin}
	bucketExpr := func(col string) string {
		return `time_bucket($1::interval, ` + col + `, ($4::int * interval '1 minute'))`
	}
	tail := fmt.Sprintf(`
		GROUP BY bucket, event_type
		ORDER BY bucket DESC
		LIMIT %d`, maxTimelineRows)

	if !p.UseCAGG {
		where := `WHERE "time" >= $2 AND "time" < $3`
		if agentID != "" {
			args = append(args, agentID)
			where += fmt.Sprintf(" AND agent_id = $%d", len(args))
		}
		return `
		SELECT ` + bucketExpr(`"time"`) + ` AS bucket, COUNT(*) AS count, event_type
		FROM events ` + where + tail, args
	}

	args = append(args, p.HeadEnd, p.LiveFrom)
	agent := ""
	if agentID != "" {
		args = append(args, agentID)
		agent = fmt.Sprintf(" AND agent_id = $%d", len(args))
	}
	// 実値の枝は 1 時間に切ってから数え、CAGG の枝と同じ形（時刻, 種類, 件数）に
	// そろえる。CAGG の 1 時間バケットは、ずれが 1 時間の倍数なら閲覧者の
	// バケット 1 つに丸ごと収まる（timelineCAGGEligible が保証する）。
	return `
		SELECT ` + bucketExpr(`t`) + ` AS bucket, SUM(n)::bigint AS count, event_type
		FROM (
			SELECT time_bucket('1 hour', "time") AS t, event_type, COUNT(*) AS n FROM events
			WHERE "time" >= $2 AND "time" < $5` + agent + `
			GROUP BY 1, 2
			UNION ALL
			SELECT bucket AS t, event_type, n FROM events_timeline_hourly
			WHERE bucket >= $5 AND bucket < $6
			  AND ` + timelineTenantPredicate + agent + `
			UNION ALL
			SELECT time_bucket('1 hour', "time") AS t, event_type, COUNT(*) AS n FROM events
			WHERE "time" >= $6 AND "time" < $3` + agent + `
			GROUP BY 1, 2
		) u` + tail, args
}
