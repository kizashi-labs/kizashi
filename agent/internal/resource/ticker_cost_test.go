package resource

import (
	"context"
	"os"
	"testing"
	"time"
)

// What a 1-millisecond no-op ticker costs.
//
// ★Why this exists: the throttle's token bucket refilled at
// `time.Second / maxRatePS`, which is 1ms at the default 1000 events/s. The
// goroutine ran on every endpoint and nothing ever drew from the bucket
// (`Acquire` was called from no non-test code -- debt ledger P5-38), so the
// cost was pure waste. Order 30 removed the bucket; this benchmark keeps the
// number measurable, because "it was only a ticker" is the kind of claim that
// gets made without a measurement.
//
// It is a Benchmark, not a Test, for two reasons:
//   - `go test` does not run it, so a timing measurement cannot make CI flaky
//   - the quantity wanted is wall-clock CPU over a fixed interval, which is not
//     what b.N iterations measure. b.N is ignored on purpose; the benchmark
//     reports ms of CPU per second of wall time as a custom metric.
//
// Run it with:
//
//	go test ./internal/resource/ -run X -bench TickerCost -benchtime 1x
//
// Set EDR_TICKER_COST_SEC to lengthen the window (default 5 seconds; longer is
// steadier on a busy box).
func BenchmarkTickerCost(b *testing.B) {
	window := 5 * time.Second
	if s := os.Getenv("EDR_TICKER_COST_SEC"); s != "" {
		if d, err := time.ParseDuration(s + "s"); err == nil && d > 0 {
			window = d
		}
	}

	measure := func(withTicker bool) float64 {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		if withTicker {
			// Exactly the shape refillTokens had: a 1ms ticker feeding a
			// buffered channel that nobody reads.
			tokens := make(chan struct{}, 1000)
			go func() {
				t := time.NewTicker(time.Second / 1000)
				defer t.Stop()
				for {
					select {
					case <-ctx.Done():
						return
					case <-t.C:
						select {
						case tokens <- struct{}{}:
						default:
						}
					}
				}
			}()
		}

		before, err := readSelfUsage()
		if err != nil {
			b.Fatalf("readSelfUsage: %v", err)
		}
		start := time.Now()
		time.Sleep(window)
		after, err := readSelfUsage()
		if err != nil {
			b.Fatalf("readSelfUsage: %v", err)
		}
		elapsed := time.Since(start)

		// ms of CPU per second of wall clock.
		return (after.CPU - before.CPU).Seconds() / elapsed.Seconds() * 1000
	}

	// ★Idle first, then with the ticker, then idle again. Measuring the ticker
	// against a single idle baseline attributes any drift on the box to the
	// ticker (the mistake section 27 was built to avoid).
	idle1 := measure(false)
	withT := measure(true)
	idle2 := measure(false)
	idleAvg := (idle1 + idle2) / 2

	b.ReportMetric(idle1, "ms/s-idle-before")
	b.ReportMetric(withT, "ms/s-with-1ms-ticker")
	b.ReportMetric(idle2, "ms/s-idle-after")
	b.ReportMetric(withT-idleAvg, "ms/s-attributable")
	b.ReportMetric((withT-idleAvg)/10, "pct-of-one-core")
	b.Logf("window=%s idle=%.3f/%.3f ms/s  ticker=%.3f ms/s  delta=%.3f ms/s (%.3f%% of one core)",
		window, idle1, idle2, withT, withT-idleAvg, (withT-idleAvg)/10)
}
