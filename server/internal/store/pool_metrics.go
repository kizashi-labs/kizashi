package store

import (
	"context"
	"time"

	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/safego"
	"github.com/edr-platform/server/internal/tick"
)

// poolMetricsInterval は接続プールの様子を測る間隔。
// プールの枯渇は秒単位で起きて秒単位で戻るので、分単位では見逃す。
const poolMetricsInterval = 15 * time.Second

// StartPoolMetrics は pgxpool の統計を Prometheus のゲージへ流し続ける。
//
// **2026-10-14 まで、この 3 本は宣言と登録だけで誰も値を入れていなかった。**
// `docs/ops/パフォーマンスチューニング.md` と `docs/ops/キャパシティ計画.md` は
// これらを「このクエリで見られます」と案内していたが、系列そのものが
// 出ていなかった。**空のグラフは「問題なし」と見分けがつかない。**
//
// 呼ぶ側は cmd/api。ctx が終われば止まる。
func StartPoolMetrics(ctx context.Context, db *DB) {
	if db == nil || db.Pool() == nil {
		return
	}
	tick.Register("db_pool_metrics", poolMetricsInterval)
	safego.Loop("store.StartPoolMetrics", func() {
		ticker := time.NewTicker(poolMetricsInterval)
		defer ticker.Stop()
		// 最初の 1 回は待たずに入れる。待つと、起動直後に見た人には
		// 「系列が無い」と「値が 0」の区別がつかない。
		samplePoolMetrics(db)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				tick.Run(ctx, "db_pool_metrics", func(context.Context) {
					samplePoolMetrics(db)
				})
			}
		}
	})
}

// samplePoolMetrics takes one sample of the pool's state.
func samplePoolMetrics(db *DB) {
	st := db.Pool().Stat()
	metrics.DBPoolAcquired.Set(float64(st.AcquiredConns()))
	metrics.DBPoolIdle.Set(float64(st.IdleConns()))
	// AcquireDuration は累積値。ヒストグラムに累積を入れると意味が壊れるので、
	// 前回との差分だけを入れる。
	cur := st.AcquireDuration()
	if d := cur - lastAcquireDuration; d > 0 {
		metrics.DBPoolWaitDuration.Observe(d.Seconds())
	}
	lastAcquireDuration = cur
}

// lastAcquireDuration は前回の累積待ち時間。samplePoolMetrics は
// StartPoolMetrics の 1 本の goroutine からしか呼ばれない。
var lastAcquireDuration time.Duration
