package resource

// Self-measurement of the agent's own CPU and resident memory.
//
// ★Why this exists: until 2026-11-10 the agent reported its own cost nowhere.
// The only numbers anyone had came from measuring it by hand over SSM
// (docs/results/live-20261008-windows-file-actor-shelf-overflow.md section 24),
// and the answer mattered — the agent takes 31.8-33.0% of one core during a
// file burst on a 2 vCPU endpoint, against a declared ceiling of 5% that was
// never enforced and has now been removed (debt ledger P5-38).
//
// You cannot set a quota you cannot observe. This is the prerequisite for
// deciding whether to cap the agent at all (order 29).
//
// ★The rate is per INTERVAL, never cumulative. A cumulative total lets a quiet
// hour dilute a burst until it disappears: the same trap as reading the agent's
// lifetime tally instead of differencing two tally lines (section 13-1). Every
// line below covers exactly one interval and says how long that interval was.

import (
	"context"
	"log/slog"
	"math"
	"runtime"
	"time"
)

// selfUsage is one reading of this process's own resource use, cumulative since
// the process started.
type selfUsage struct {
	// CPU is kernel + user CPU time consumed since process start.
	CPU time.Duration

	// RSSBytes is current resident set / working set size. Valid only when
	// RSSKnown is true.
	//
	// ★RSSKnown exists because "0 bytes resident" is not a thing a live process
	// can be, and reporting 0 for "could not read it" is the mistake this
	// codebase keeps paying for (see memState in internal/collector). A platform
	// that cannot read current RSS omits the field instead.
	RSSBytes uint64
	RSSKnown bool

	// AnonBytes is the anonymous part of RSSBytes: what is left after taking
	// out file-backed and shared pages. Linux only (statm's resident minus
	// shared); other platforms leave AnonKnown false and the ceiling falls back
	// to RSSBytes.
	//
	// ★It exists for the memory ceiling, which forces a GC and therefore must
	// compare only memory a GC can release. On an eBPF endpoint RSS includes
	// ~142MB of bpf-map ring-buffer pages that no GC touches (P5-45; numbers in
	// statmReading).
	AnonBytes uint64
	AnonKnown bool
}

// readSelfUsageFn is replaceable so the reporter's arithmetic can be tested
// without having to make a real process burn a known amount of CPU. Same
// pattern as readVmRSSFn in internal/collector.
var readSelfUsageFn = readSelfUsage

// ReportSelfUsage logs the agent's own CPU and memory use once per interval,
// as a rate over that interval.
//
// ★It is a method so the line can carry the memory ceiling and whether the
// agent is currently over it. Before order 30 that state (paused) was readable
// only through IsPaused, which nothing outside tests called — the same
// "declared but unobserved" shape as the ceilings P5-38 is about. Now the
// number and the state are read together.
//
// It blocks until ctx is done, so call it in a goroutine.
func (t *Throttle) ReportSelfUsage(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		return
	}

	prev, err := readSelfUsageFn()
	if err != nil {
		// Say it once and stop. A reporter that logs the same failure every
		// interval forever teaches readers to skip the line.
		slog.Warn("自身の資源使用量が読めないため、定期報告を行いません", "error", err)
		return
	}
	prevAt := time.Now()

	// Not `t`: the receiver is `t` now (the reporter is a method).
	tick := time.NewTicker(interval)
	defer tick.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			// ★No early jump on failure. A `continue`/`break` here would be
			// one more "failure handled by moving on" site, which is the shape
			// internal/agentcontract ratchets down — and the shape is right to
			// distrust: it is how a read that never works again becomes a
			// reporter that silently reports nothing. Reported, and the
			// baseline is left where it was, so the next successful read
			// covers the gap instead of pretending the interval did not exist.
			cur, err := readSelfUsageFn()
			if err != nil {
				slog.Warn("自身の資源使用量の読み取りに失敗しました（次の区間で測り直します）",
					"error", err)
			} else {
				now := time.Now()
				elapsed := now.Sub(prevAt)
				cpuDelta := cur.CPU - prev.CPU
				prev, prevAt = cur, now

				if elapsed > 0 {
					t.logSelfUsage(cur, elapsed, cpuDelta)
				}
			}
		}
	}
}

// logSelfUsage is split out so the shape of the line is one thing to read, and
// so the test can assert on the numbers rather than on the call site.
func (t *Throttle) logSelfUsage(cur selfUsage, elapsed, cpuDelta time.Duration) {
	cores := runtime.NumCPU()

	msPerSec := cpuDelta.Seconds() / elapsed.Seconds() * 1000
	pctOneCore := cpuDelta.Seconds() / elapsed.Seconds() * 100

	attrs := []any{
		"interval_s", round1(elapsed.Seconds()),
		"cpu_ms_per_s", round2(msPerSec),
		// ★Both percentages, because they are routinely confused and the
		// difference is the whole point on a small endpoint: 33% of one core
		// is 16.5% of a 2 vCPU box and 2.1% of a 16 core one.
		"cpu_pct_one_core", round2(pctOneCore),
		"cores", cores,
	}
	if cores > 0 {
		attrs = append(attrs, "cpu_pct_box", round2(pctOneCore/float64(cores)))
	}
	if cur.RSSKnown {
		attrs = append(attrs, "rss_mb", round1(float64(cur.RSSBytes)/(1024*1024)))
	}
	// ★Logged next to rss_mb because the ceiling compares this one on Linux
	// (P5-45). A line that shows only rss_mb=264 beside mem_limit_mb=150 and
	// mem_over_limit=false would read as a bug.
	if cur.AnonKnown {
		attrs = append(attrs, "rss_anon_mb", round1(float64(cur.AnonBytes)/(1024*1024)))
	}
	// The memory ceiling is the one declared limit that still does something
	// (monitorMemory forces a GC above it), so it is worth reporting against,
	// together with whether we are over it right now. There is deliberately no
	// CPU ceiling and no event-rate cap to compare with — see P5-38.
	//
	// ★`mem_over_limit_s` is the other half of P5-45: how LONG it has been over,
	// not just that it is. #2173 fixed exceeding the ceiling in the measured
	// shape; its ledger entry left "nothing reports an endpoint that keeps
	// exceeding it" open, and this is that. The two measured endpoints printed
	// the same mem_over_limit=true — ENDPOINT-01 back inside one tick (0-3 samples a
	// day), ip-10-0-0-11 over on every sample for 12 days.
	// ★The Go heap breakdown, so a raised RSS can be read as "something holds
	// it" (heap_live_mb) or "the runtime has not given it back" (heap_free_mb)
	// without swapping the endpoint to a hand build (heap_breakdown.go).
	attrs = append(attrs, heapAttrs(readHeapBreakdownFn())...)
	attrs = append(attrs,
		"mem_limit_mb", t.MemLimitMB(),
		"mem_over_limit", t.IsPaused(),
		"mem_over_limit_s", t.OverLimitSeconds(),
		"mem_over_limit_sustained", t.SustainedOverLimit(),
	)

	slog.Info("エージェント自身の資源使用量", attrs...)
}

func round1(f float64) float64 { return math.Round(f*10) / 10 }
func round2(f float64) float64 { return math.Round(f*100) / 100 }
