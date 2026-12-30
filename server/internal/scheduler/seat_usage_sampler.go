package scheduler

import (
	"context"
	"github.com/edr-platform/server/internal/metrics"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/license"
	"github.com/edr-platform/server/internal/store"
)

// seatUsageSampleInterval は契約台数を観測する間隔。
//
// **登録のときだけ記録すると、記録は穴だらけになる。** 上限ゲート
// （middleware.RecordSeatOverage）が走るのは enrollment の経路だけで、
// 既存端末の心拍には付いていない。休眠（30 日沈黙）から復帰した端末は
// 心拍だけで `online` に戻るので、**登録を 1 件も通さずに台数が増え得る**。
// 精算の根拠にするなら、台数そのものを定期的に見る必要がある。
//
// 1 時間ごとにしてあるのは、日ごとのピークを拾うのに十分で、かつ 1 日 24 行の
// upsert で済むため（表は 1 日 1 行に畳む）。
const seatUsageSampleInterval = time.Hour

// SeatUsageSampler は契約台数を定期的に観測して seat_usage_daily に残す。
//
// 利用規約 §7.2 の「超過分は翌月精算」の根拠になる数字を作るのが仕事である
// （台帳 P3-3）。**精算の式は選ばない** —— 日ごとの観測を残すだけで、
// 月のピークか平均か月末かは billing 側が決める。
type SeatUsageSampler struct {
	mgr   *license.Manager
	seats *store.SeatUsageStore
}

func NewSeatUsageSampler(pool *pgxpool.Pool, mgr *license.Manager) *SeatUsageSampler {
	return &SeatUsageSampler{mgr: mgr, seats: store.NewSeatUsageStore(pool)}
}

func (s *SeatUsageSampler) Run(ctx context.Context) {
	if s.mgr == nil || s.seats == nil {
		slog.Warn("seat_usage_sampler: ライセンス管理または記録先が無いので観測しません。" +
			"契約台数の超過は翌月の精算から漏れます")
		return
	}
	// **設定のゲートより後に登録する**（heartbeat.go の register の注記）。
	register("seat_usage_sampler", seatUsageSampleInterval)

	// 起動直後に 1 回。再起動を挟んだ日に 1 行も無い状態を避ける。
	timer := time.NewTimer(2 * time.Minute)
	defer timer.Stop()
	ticker := time.NewTicker(seatUsageSampleInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			trackRun(ctx, "seat_usage_sampler", s.sample)
		case <-ticker.C:
			trackRun(ctx, "seat_usage_sampler", s.sample)
		}
	}
}

func (s *SeatUsageSampler) sample(ctx context.Context) {
	usage, err := s.mgr.GetUsage(ctx)
	if err != nil {
		// **数えられなかったことを 0 台として記録しない。** 0 は「1 台も使って
		// いない」と読まれ、その日の超過が消える（license の
		// usage_honesty_test.go が留めているのと同じ形）。
		// **fail で上げる。** この回は仕事（観測を残す）を終えていない。
		// Warn で戻るだけでは、呼び出し側が次の周回なので誰にも届かない
		// （bare_log_and_return_test.go）。請求の根拠が欠けた回は、
		// 気づける形で残す必要がある。
		fail(ctx, err, "seat_usage_sampler: 使用量を数えられなかったので記録しません")
		return
	}
	if err := s.seats.RecordObservation(ctx, usage.AgentsActive, usage.AgentLimit); err != nil {
		// 同じく、この回は観測を残せていない。**超過が請求から漏れる**ので
		// fail で上げる。
		fail(ctx, err, "seat_usage_sampler: 観測を記録できませんでした。"+
			"この時点の超過は翌月の精算から漏れます",
			"agents_active", usage.AgentsActive, "agent_limit", usage.AgentLimit)
		return
	}
	// 指標にも出す。**上限が拒否ではなくなったので、増え方を見張る必要がある**
	// （台帳 P3-3。警報は deploy/prometheus/rules/edr-alerts.yml）。
	//
	// ★**数えられなかったときは触らない。** 上の分岐で戻っているので、
	// ここに来るのは数えられたときだけ。0 を入れると「1 台も使っていない」に
	// 見え、超過の警報が黙る。
	metrics.LicensedSeatsUsed.Set(float64(usage.AgentsActive))
	metrics.LicensedSeatLimit.Set(float64(usage.AgentLimit))
	overage := 0
	if usage.AgentLimit > 0 && usage.AgentsActive > usage.AgentLimit {
		overage = usage.AgentsActive - usage.AgentLimit
	}
	metrics.SeatOverage.Set(float64(overage))

	if usage.AgentLimit > 0 && usage.AgentsActive > usage.AgentLimit {
		slog.Info("seat_usage_sampler: 契約台数を超過しています（利用規約 §7.2 の翌月精算）",
			"agents_active", usage.AgentsActive,
			"agent_limit", usage.AgentLimit,
			"overage", usage.AgentsActive-usage.AgentLimit)
	}
}
