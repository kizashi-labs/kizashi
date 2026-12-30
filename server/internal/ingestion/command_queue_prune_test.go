package ingestion

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"github.com/edr-platform/server/internal/metrics"
)

// 掃除できなかった回は、回ったことだけを残し、成功とは刻まない。
//
// DB は要らない。誰も聞いていないポートへ向けたプールで、毎回失敗させる。
func TestPruneFailureIsNotRecordedAsSuccess(t *testing.T) {
	pool, err := pgxpool.New(context.Background(),
		"postgres://u:p@127.0.0.1:1/x?sslmode=disable&connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	runs := metrics.SchedulerRuns.WithLabelValues(commandQueuePruneWorker)
	failures := metrics.SchedulerFailures.WithLabelValues(commandQueuePruneWorker)
	component := metrics.BackgroundFailures.WithLabelValues(commandQueuePruneWorker)
	success := metrics.SchedulerLastSuccessTimestamp.WithLabelValues(commandQueuePruneWorker)
	success.Set(0)
	runs0, failures0, component0 := counterValue(runs), counterValue(failures), counterValue(component)

	const every = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		NewDBCommandQueue(pool, 0).RunPrune(ctx, every)
	}()
	deadline := time.Now().Add(20 * time.Second)
	for counterValue(runs) == runs0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done

	if counterValue(runs) == runs0 {
		t.Fatal("回ったことが残っていません（edr_scheduler_runs_total）")
	}
	if counterValue(failures) == failures0 {
		t.Error("掃除できなかった回が、失敗として数えられていません")
	}
	if counterValue(component) == component0 {
		t.Error("部品の失敗（edr_background_failures_total）に出ていません")
	}
	if got := pruneGauge(success); got != 0 {
		t.Errorf("掃除できていないのに last_success が押されています: %v", got)
	}
	// 登録と周期。EDRSchedulerRegisteredButNeverRan はこの 2 つを読む。
	if got := pruneGauge(metrics.SchedulerRegistered.WithLabelValues(commandQueuePruneWorker)); got != 1 {
		t.Errorf("edr_scheduler_registered = %v、want 1", got)
	}
	if got := pruneGauge(metrics.SchedulerInterval.WithLabelValues(commandQueuePruneWorker)); got != every.Seconds() {
		t.Errorf("edr_scheduler_interval_seconds = %v、want %v", got, every.Seconds())
	}
}

func pruneGauge(m prometheus.Metric) float64 {
	var out dto.Metric
	if err := m.Write(&out); err != nil {
		return -1
	}
	return out.GetGauge().GetValue()
}
