package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
)

// SeatUsageStore は契約台数の観測を残す。
//
// 利用規約 §7.2 は超過分を翌月精算すると定める。拒否ではなく記録に替えたので
// （台帳 P3-3）、**精算の根拠になる数字がどこかに durable に残っている必要がある。**
// それがこの表である（migration 551）。
//
// ★**テナントで分けない。** ライセンスは配備単位（license_info に tenant_id が
// 無く、GetUsage もテナントで絞らない）。分けると、上限自身が持っていない精度を
// 捏造することになる。
type SeatUsageStore struct {
	pool *pgxpool.Pool
}

func NewSeatUsageStore(pool *pgxpool.Pool) *SeatUsageStore {
	return &SeatUsageStore{pool: pool}
}

// RecordObservation はいまの台数を今日の行に記録する。
//
// **その日のピークを残す**（上書きしない）。観測は 1 時間ごとなので、上書きだと
// 「最後に見た値」になり日中の超過が消える —— 朝 100 台・夕方 40 台なら、
// その日の超過が 0 と記録されて請求から丸ごと落ちる。
//
// `agentLimit <= 0` は無制限（プランの既定値の意味）なので、超過は常に 0 とする。
func (s *SeatUsageStore) RecordObservation(ctx context.Context, active, agentLimit int) error {
	overage := 0
	if agentLimit > 0 && active > agentLimit {
		overage = active - agentLimit
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO seat_usage_daily (day, agents_active, agent_limit, overage)
		VALUES (CURRENT_DATE, $1, $2, $3)
		ON CONFLICT (day) DO UPDATE SET
			agents_active = GREATEST(seat_usage_daily.agents_active, EXCLUDED.agents_active),
			agent_limit   = EXCLUDED.agent_limit,
			overage       = GREATEST(seat_usage_daily.overage, EXCLUDED.overage),
			last_observed = NOW()`,
		active, agentLimit, overage)
	if err != nil {
		return fmt.Errorf("契約台数の観測を記録できませんでした: %w", err)
	}
	return nil
}
