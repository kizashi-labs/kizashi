package scheduler

import (
	"context"
	"log/slog"
	"strconv"
	"time"

	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/store"
)

// EndpointHealthExporter は端末ごとの最終受信と、イベント種別ごとの件数
// （直近 3 時間と、過去 7 日の同じ時間帯）を Prometheus に出す。
//
// 判定はしない。「ある端末のある種別が 0 になった」「ある端末が黙った」は
// deploy/prometheus/rules/edr-alerts.yml の edr_endpoint_health が決める。
// 材料と判定を分けたのは、判定を promtool で単体試験できるようにするため
// （deploy/prometheus/tests/endpoint-health.test.yml）。
//
// **リリースの直後に一番効く。** 2026-09-29 の 1.4.20 は、RHEL 機の 3 時間の
// 途絶と Windows のファイル監視の全停止を、どちらもサーバの外形を正常に
// 保ったまま起こした。材料（events_hourly）は 1 時間ごとに埋まっていたのに
// 誰も読んでいなかった。
type EndpointHealthExporter struct {
	agents   *store.AgentStore
	interval time.Duration
}

// NewEndpointHealthExporter を作る。interval が 0 以下なら 2 分。
//
// events_hourly は 1 時間ごとにしか動かないので件数のためだけなら 1 時間で
// 足りるが、最終受信は分単位で変わる。2 分はその間を取っている
// （クエリは検証EC2 の実データで 60ms 前後）。
func NewEndpointHealthExporter(agents *store.AgentStore, interval time.Duration) *EndpointHealthExporter {
	if interval <= 0 {
		interval = 2 * time.Minute
	}
	return &EndpointHealthExporter{agents: agents, interval: interval}
}

// Run は goroutine として呼ぶ。**起動直後に 1 回回す** —— 最初の tick まで
// 待つと、api を作り直すたびに系列が消え、absent() のルールが材料の欠落として
// 鳴る。
func (e *EndpointHealthExporter) Run(ctx context.Context) {
	register("endpoint_health", e.interval)
	slog.Info("端末ごとの健全性の書き出しを開始しました", "interval", e.interval)
	trackRun(ctx, "endpoint_health", e.once)

	ticker := time.NewTicker(e.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			trackRun(ctx, "endpoint_health", e.once)
		}
	}
}

func (e *EndpointHealthExporter) once(ctx context.Context) {
	h, err := e.agents.EndpointHealth(ctx)
	if err != nil {
		// **前の値を残さない。** 残すと最終受信が古いまま止まり、全端末が
		// 「黙った」ように見える —— 読めなかったことが端末の障害にすり替わる。
		// 消せば absent() のルールが「材料が無い」として鳴る。そちらが本当の姿。
		publishEndpointHealth(nil)
		fail(ctx, err, "端末ごとの健全性を読めませんでした")
		return
	}
	publishEndpointHealth(h)
}

// publishEndpointHealth は 1 回分の材料で系列を丸ごと置き換える。nil なら全部消す。
//
// Reset してから入れ直すので、消えた端末・消えた種別の系列は残らない。
// Reset と Set の間に scrape が挟まると一瞬欠けるが、ルールは全部 for: を
// 持つので鳴らない。
func publishEndpointHealth(h *store.EndpointHealth) {
	metrics.EndpointLastSeen.Reset()
	metrics.EndpointEventsRecent.Reset()
	metrics.EndpointEventsBaselineMin.Reset()
	metrics.EndpointHealthWindowEnd.Reset()
	if h == nil {
		return
	}

	for _, hb := range h.Heartbeats {
		metrics.EndpointLastSeen.
			WithLabelValues(hb.Host, hb.OSType, hb.Version, strconv.FormatBool(hb.Watchdog)).
			Set(float64(hb.LastSeen.Unix()))
	}

	// 窓が無い＝直近 3 日に集計が 1 件も無い。件数も出さない（出せば 0 件が
	// 「全種別が止まった」に読まれる）。window_end の不在で鳴らす。
	if h.WindowEnd.IsZero() {
		return
	}
	metrics.EndpointHealthWindowEnd.WithLabelValues("events_hourly").
		Set(float64(h.WindowEnd.Unix()))

	for _, v := range h.Volumes {
		metrics.EndpointEventsRecent.WithLabelValues(v.Host, v.EventType).Set(float64(v.Recent))
		if v.BaselineDays >= store.EndpointHealthMinBaselineDays {
			metrics.EndpointEventsBaselineMin.WithLabelValues(v.Host, v.EventType).
				Set(float64(v.BaselineMin))
		}
	}
}
