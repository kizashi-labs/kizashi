package behavioral

import (
	"context"
	"math"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// baselineTargetEventsPerHour は「この端末は十分に喋った」と見なす1時間あたりの
// イベント数。量の側の目安にだけ使います。
const baselineTargetEventsPerHour = 100

// BaselineConfidence は学習がどれだけ進んだかを 0-100 で返します。
//
// 以前はイベント数だけで決めていました（dataPoints ÷ lookbackDays×24×100）。
// 30 日設定なら 72,000 件で 100% に張り付くので、**1 日で 400 万件を出す賑やかな
// 端末が初日から「信頼度 100%」**になります。学習期間のうち 1 日しか見ていない
// ベースラインを「確立済み」と呼んでいたことになり、その土台の上で
// 「見たことのないプロセス」を判定していました。
//
// 量と広さの低い方を採ります。どちらも 1 を超えては意味がないので頭打ちにします。
//
//   - 量  = イベント数 ÷ 目標イベント数
//   - 広さ = イベントのあった日数 ÷ 学習期間の日数
//
// 賑やかな 1 日は量を満たしますが広さを満たしません。逆に毎日少しずつ喋る端末は
// 広さを満たしても量が足りません。**足りていない方を答えます。**
func BaselineConfidence(dataPoints int64, activeDays, lookbackDays int) int {
	if lookbackDays <= 0 {
		return 0
	}
	target := float64(lookbackDays) * 24 * baselineTargetEventsPerHour
	volume := float64(dataPoints) / target
	coverage := float64(activeDays) / float64(lookbackDays)

	score := math.Min(volume, coverage)
	score = math.Min(score, 1)
	if score < 0 {
		score = 0
	}
	return int(score * 100)
}

// countActiveDays はイベントのあった日数を数えます。
//
// 「何件あったか」ではなく「何日にまたがっているか」なので、1 日に固まった
// 大量のイベントはここで 1 と数えられます。
func countActiveDays(ctx context.Context, pool *pgxpool.Pool, agentID string, since time.Time) (int, error) {
	var days int
	err := pool.QueryRow(ctx, `
		SELECT COUNT(DISTINCT date_trunc('day', time))
		FROM events
		WHERE agent_id = $1::uuid
		  AND time >= $2
	`, agentID, since).Scan(&days)
	return days, err
}
