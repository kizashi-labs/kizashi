package behavioral

import (
	"context"
	"fmt"
	"time"
)

// api のベースライン再構築（BuildEnrichedBaseline）が、件数・日数・曜日×時刻を
// 事前集計（events_hourly）から読むための「窓の割り方」。台帳 P4-40。
//
// ★**以前は 3 つとも生の events を数えていた。** 検証 EC2 の pg_stat_statements
// （2026-12-09〜10、4 周 × 4 台 = 16 回の累計）では、この 3 文で 1,787 秒・
// read 2,366 万ブロック。同じ件数・日数を detection（baselineConfidence）は
// events_hourly で数えていて 0.3 秒・read 0.35 万だった。
//
// ★**ただし events_hourly だけでは答えない。** 画面（/endpoints/behavioral-baseline）
// は件数そのもの（data_points_collected）を出しているので、「速いが少し違う数字」で
// 置き換えない。events_hourly は `materialized_only=true` で、更新ポリシーは
// `end_offset => 1 hour`。CAGG だけで数えると、実体化されていない直近の数時間と、
// 窓の先頭の端数の時間が落ちる。ueba の network 件数（ueba_cagg_plan.go）と同じく、
// 窓を**重なりなく 3 つに割る**:
//
//	[窓の先頭, 最初の完全なバケット)   events（端数。最大 1 時間）
//	[最初の完全なバケット, 透かし)     events_hourly
//	[透かし, いま]                     events（未実体化の尻尾。ふつう 1〜3 時間）
//
// ★**CAGG は加速器であって、正の出どころではない。** 実体化が無い・古いときは
// events が窓を丸ごと見る（useCAGG=false）。答えは変わらず、以前と同じ速さに
// 戻るだけ。端（透かし）を読めないときは失敗として返す（planHourly）。
//
// ★**残る差**: 既に実体化されたバケットへ後から届いたイベント（端末がオフラインの
// あいだ溜めて、再接続時に元の時刻で書かれた分）は、次の refresh まで CAGG に
// 入らない。refresh が見直すのは直近 3 日（migration 002 の `start_offset`）なので、
// **3 日より古い時刻で届いた分は CAGG に入らないまま**になる。信頼度の側は
// detection と同じく「しきい値に届かない端末だけ events で数え直し、大きい方を
// 採る」で受ける（enrich.go の enrichedActivity）。
//
// ★**時間帯**: `time_bucket('1 hour', time)` は UTC の時刻境界に揃う。セッションの
// 時間帯（compose では `TZ: UTC`）が UTC から整数時間ずれているだけなら、
// バケットの中の時刻はどれも同じ日・同じ曜日・同じ時刻に入るので、
// `date_trunc('day', bucket)` / `EXTRACT(DOW|HOUR FROM bucket)` は `time` で
// 数えたのと同じ答えになる。30 分ずれの時間帯（Asia/Kolkata など）では、
// バケットの後半 30 分ぶんが 1 つ前の時刻に寄る。

// hourlyMaxStaleness — 透かしがこれより古ければ CAGG を使わない。
// 値と理由は ueba の uebaCAGGMaxStaleness と同じ（構造上の最大 3 時間の 2 倍）。
// 更新が止まったまま古い中身を返し続けると、遅れて届いた分が永久に見えない。
const hourlyMaxStaleness = 6 * time.Hour

// hourlySplit — 窓をどう割るか。
type hourlySplit struct {
	// useCAGG が false なら、events だけで窓を丸ごと読む。
	useCAGG bool
	// windowStart — 窓の先頭。SQL の NOW() ではなく Go で 1 回決める。
	windowStart time.Time
	// headEnd — `[windowStart, headEnd)` は events から読む。
	headEnd time.Time
	// liveFrom — 実体化済みの上端。`[liveFrom, いま]` は events から読む。
	liveFrom time.Time
}

// firstCompleteHour — 窓の先頭以降で最初に始まる 1 時間バケット（UTC の境界）。
func firstCompleteHour(windowStart time.Time) time.Time {
	t := windowStart.Truncate(time.Hour)
	if t.Equal(windowStart) {
		return windowStart
	}
	return t.Add(time.Hour)
}

// makeHourlySplit — 透かし（新しい端）と古い端から、重なりのない 3 分割を決める。
//
//	透かし・古い端が無い（NULL）  → useCAGG=false（実体化された範囲が無い）
//	透かし <= headEnd             → useCAGG=false（CAGG の寄与が無い）
//	透かしが古すぎる              → useCAGG=false（更新が止まっている）
//	それ以外                      → 3 分割
//
// ★**古い端も見る。** 透かしは実体化の新しい端しか表さないので、初回の実体化中
// （新しい側から進む）は `[窓の先頭, 透かし)` に穴がある（ueba で 2026-11-20 に
// 窓の 51% が落ちた）。CAGG に任せる範囲の始まりは、最初の完全なバケットと
// 古い端の遅いほう。
func makeHourlySplit(watermark, oldest *time.Time, now, windowStart time.Time) hourlySplit {
	s := hourlySplit{windowStart: windowStart, headEnd: firstCompleteHour(windowStart)}
	if watermark == nil || oldest == nil {
		return s
	}
	if oldest.After(s.headEnd) {
		s.headEnd = *oldest
	}
	if !watermark.After(s.headEnd) {
		return s
	}
	if now.Sub(*watermark) > hourlyMaxStaleness {
		return s
	}
	s.useCAGG = true
	s.liveFrom = *watermark
	return s
}

// hourlyWatermark — events_hourly の実体化の端（新しい側と古い側）。
//
// ★**端末ごとではなく表全体で取る。** refresh は時間の範囲で実体化するので、
// 端末ごとの max(bucket) は「その端末が最後に喋った時刻」になり、静かな端末では
// 尻尾が長くなる（答えは同じだが遅い）。表全体の max(bucket) も「どれかの端末が
// 最後に喋った時間帯」だが、4 台の検証 EC2 で数時間空くことはない。
func (e *Engine) hourlyWatermark(ctx context.Context) (watermark, oldest *time.Time, err error) {
	err = e.pool.QueryRow(ctx, `
		/* behavioral: events_hourly の実体化の端 */
		SELECT max(bucket) + INTERVAL '1 hour', min(bucket) FROM events_hourly`,
	).Scan(&watermark, &oldest)
	return watermark, oldest, err
}

// planHourly は窓の割り方を決める。
//
// ★**透かしを読めなければ失敗として返す。** 以前は警告を出して events だけの
// 割り方へ退避していたが、それは「読めなかった」を値（遅い割り方）に変える形で、
// 呼び出し元からは区別がつかない（answered_with_a_value_test.go のラチェット）。
// events_hourly を読めない DB で events の 30 日ぶんを数えに行くより、その端末の
// 再構築を失敗として数える方が、P4-40 の山が戻ったことに気づける。
// 透かしが無い・古いとき（読めたうえで使えない）は events だけで読む。
func (e *Engine) planHourly(ctx context.Context, now, windowStart time.Time) (hourlySplit, error) {
	wm, oldest, err := e.hourlyWatermark(ctx)
	if err != nil {
		return hourlySplit{}, fmt.Errorf("events_hourly の端を読めませんでした: %w", err)
	}
	return makeHourlySplit(wm, oldest, now, windowStart), nil
}

// activityTotalsSQL — 件数と、イベントのあった日数。$1=agent_id。
//
// ★**useCAGG=false のときは events_hourly を 1 文字も書かない。** 範囲が空でも
// PostgreSQL は関係を解決して権限を見るので、表が無い・権限が無い環境で
// ベースラインごと落ちる。
//
// 日数は 3 つの部分の日付を合わせてから DISTINCT を取る（端数・尻尾の日と
// CAGG の日が同じ日なら 1 と数える）。
func activityTotalsSQL(s hourlySplit) string {
	if !s.useCAGG {
		return `
		SELECT COUNT(*)::bigint, COUNT(DISTINCT date_trunc('day', time))::int
		FROM events
		WHERE agent_id = $1::uuid AND time >= $2`
	}
	return `
		SELECT COALESCE(SUM(n), 0)::bigint, COUNT(DISTINCT d)::int FROM (
			SELECT COUNT(*)::bigint AS n, date_trunc('day', time) AS d FROM events
			WHERE agent_id = $1::uuid AND time >= $2 AND time < $3
			GROUP BY 2
			UNION ALL
			SELECT SUM(event_count)::bigint, date_trunc('day', bucket) FROM events_hourly
			WHERE agent_id = $1::uuid AND bucket >= $3 AND bucket < $4
			GROUP BY 2
			UNION ALL
			SELECT COUNT(*)::bigint, date_trunc('day', time) FROM events
			WHERE agent_id = $1::uuid AND time >= $4
			GROUP BY 2
		) u`
}

// heatmapSQL — 曜日 × 時刻の件数。$1=agent_id。activityTotalsSQL と同じ割り方。
func heatmapSQL(s hourlySplit) string {
	if !s.useCAGG {
		return `
		SELECT EXTRACT(DOW FROM time)::int  AS dow,
		       EXTRACT(HOUR FROM time)::int AS hr,
		       COUNT(*)::bigint             AS cnt
		FROM events
		WHERE agent_id = $1::uuid AND time >= $2
		GROUP BY dow, hr`
	}
	return `
		SELECT dow, hr, SUM(n)::bigint AS cnt FROM (
			SELECT EXTRACT(DOW FROM time)::int AS dow, EXTRACT(HOUR FROM time)::int AS hr,
			       COUNT(*)::bigint AS n
			FROM events
			WHERE agent_id = $1::uuid AND time >= $2 AND time < $3
			GROUP BY 1, 2
			UNION ALL
			SELECT EXTRACT(DOW FROM bucket)::int, EXTRACT(HOUR FROM bucket)::int,
			       SUM(event_count)::bigint
			FROM events_hourly
			WHERE agent_id = $1::uuid AND bucket >= $3 AND bucket < $4
			GROUP BY 1, 2
			UNION ALL
			SELECT EXTRACT(DOW FROM time)::int, EXTRACT(HOUR FROM time)::int, COUNT(*)::bigint
			FROM events
			WHERE agent_id = $1::uuid AND time >= $4
			GROUP BY 1, 2
		) u
		GROUP BY dow, hr`
}

// hourlyArgs — activityTotalsSQL / heatmapSQL と対になる引数（順番を合わせること）。
func hourlyArgs(agentID string, s hourlySplit) []any {
	if !s.useCAGG {
		return []any{agentID, s.windowStart}
	}
	return []any{agentID, s.windowStart, s.headEnd, s.liveFrom}
}

// enrichedEstablishedMin — 画面のベースラインが「確立済み」になる信頼度の下限
// （BuildEnrichedBaseline の status）。数え直すかどうかもここで決める。
const enrichedEstablishedMin = 70

// enrichedActivity は、画面のベースラインの件数（data_points_collected）と、
// イベントのあった日数を返す。
//
// まず events_hourly ＋ 端数・尻尾だけ events で数える。それで信頼度が
// 「確立済み」に届けば終わり。**届かないときだけ events で窓を丸ごと数え直し、
// 大きい方を採る**（detection の baselineConfidence と同じ扱い）。CAGG に入って
// いないのは、3 日より古い時刻で後から届いた分（hourly_split.go の「残る差」）
// で、それが原因で学習不足に見える端末だけを救う。数え直しても上がらなかった
// 端末は recountQuietFor のあいだ数え直さない（detection と同じ記録を使う）。
func (e *Engine) enrichedActivity(ctx context.Context, agentID string, now, since time.Time, lookbackDays int) (points int64, days int, err error) {
	split, err := e.planHourly(ctx, now, since)
	if err != nil {
		return 0, 0, err
	}
	if err := e.pool.QueryRow(ctx, activityTotalsSQL(split), hourlyArgs(agentID, split)...).
		Scan(&points, &days); err != nil {
		return 0, 0, fmt.Errorf("イベント数と日数 を取得できませんでした: %w", err)
	}
	if !split.useCAGG {
		// 既に events で窓を丸ごと数えている。数え直す意味が無い。
		return points, days, nil
	}
	fast := BaselineConfidence(points, days, lookbackDays)
	if fast >= enrichedEstablishedMin || !e.shouldRecount(agentID, now) {
		return points, days, nil
	}
	rawSplit := hourlySplit{windowStart: since}
	var rawPoints int64
	var rawDays int
	if err := e.pool.QueryRow(ctx, activityTotalsSQL(rawSplit), hourlyArgs(agentID, rawSplit)...).
		Scan(&rawPoints, &rawDays); err != nil {
		// 分からないまま低い値を返すと、学習済みの端末を「学習不足」として保存する。
		return 0, 0, fmt.Errorf("イベント数と日数 を events で数え直せませんでした: %w", err)
	}
	raw := BaselineConfidence(rawPoints, rawDays, lookbackDays)
	e.recordRecount(agentID, raw > fast, now)
	if raw > fast {
		return rawPoints, rawDays, nil
	}
	return points, days, nil
}

// SplitHourlyWindow は makeHourlySplit を他のパッケージへ出す口。1 時間ごとの
// 事前集計で [headEnd, liveFrom) を、残りの両端を events で読む。ok=false なら
// 集計は使えない（無い・古い・窓に掛からない）ので events で丸ごと読む。
func SplitHourlyWindow(watermark, oldest *time.Time, now, windowStart time.Time) (headEnd, liveFrom time.Time, ok bool) {
	s := makeHourlySplit(watermark, oldest, now, windowStart)
	return s.headEnd, s.liveFrom, s.useCAGG
}
