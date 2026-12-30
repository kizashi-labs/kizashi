// Package resource monitors the agent's own memory use and reports what the
// agent costs (see selfusage.go).
//
// ★What this package does NOT do: it does not cap the agent's CPU. It used to
// export DefaultMaxCPUPercent = 5.0, described as a "soft CPU ceiling", and
// nothing ever read it — New() stored the value in a field with no readers, so
// the comment was the only place the ceiling existed. It was removed rather
// than wired up, because the measurement says 5% is the wrong number as well
// as an unenforced one: on a 2 vCPU Windows endpoint the agent sits at 5.5-5.6%
// of one core when NOTHING is happening, and reaches 31.8-33.0% during a file
// burst. Enforcing 5% would have throttled the agent permanently, and
// throttling an ETW consumer does not save work — it loses events.
// Measurement: docs/results/live-20261008-windows-file-actor-shelf-overflow.md
// section 24 (2026-11-10, ENDPOINT-01).
//
// The only CPU ceiling that is actually enforced anywhere is systemd's
// CPUQuota=50% in agent/deploy/linux/edr-agent-ebpf.service. The Windows
// service is registered with no resource governance at all. The server-side
// policy field cpu_limit_pct is no longer even received: order 31 (2026-11-18)
// took it out of apply_policy on both ends and off the two policy screens,
// since nothing here can honour it. It remains in the REST request and the
// agent_policies column so stored policies keep working.
//
// ★The event-rate limiter is gone too (order 30, 2026-11-11). It was a token
// bucket refilled at time.Second/maxRatePS, which is 1ms at the configured
// default of 1000 events/s, and Acquire — the only thing that drew from it —
// was called from no non-test code. Three measurements decided removal over
// wiring it up:
//
//   - A 1ms Go ticker on Windows does not tick 1000x/s. Measured on an 8-core
//     Windows 11 box: 1,105-3,511 ticks where 6,000 were asked (18-59% of
//     nominal, three runs). So the "1000 events/s" cap would in fact have been
//     ~180-590/s.
//   - The agent takes 7,890-8,165 file events/s during a burst (section 24-3),
//     so the cap would have throttled it to roughly 1/20 of the real load.
//   - Throttling an ETW consumer does not save work. Section 27 measured a
//     below-normal-priority consumer losing 116,698 events across 3 windows
//     where the normal-priority one lost none. Making the consumer wait has
//     the same shape: the provider drops events on the way in, and the loss
//     does not appear in any counter the consumer can see.
//
// The dead goroutine was not free either: at 120-150us per wakeup it cost
// 23-134 ms/s (2.3-13.4% of one core) on the box above, varying with how many
// ticks Windows actually delivered. BenchmarkTickerCost keeps that measurable.
//
// Memory is still watched: monitorMemory forces a GC above the ceiling and says
// so in the log. Nothing stops collecting.
//
// ★The memory ceiling is the one resource limit in this package that an
// operator can set and the endpoint will honour (order 33, 2026-11-22). It
// starts at DefaultMaxMemoryMB and SetMemLimitMB replaces it when a policy
// arrives. That is the opposite of the three limits above, and the reason is
// the same in each case: here there is a mechanism — the forced GC — and the
// endpoint record shows it working. Measured on ENDPOINT-01 across 2 days on
// 1.4.50: 140 transitions, each trip on a genuine resident size (151-246MB)
// and each recovery within one 10s tick (down to 63-131MB). Section 31.
package resource

import (
	"context"
	"fmt"
	"log/slog"
	"runtime"
	"sync/atomic"
	"time"
)

const (
	// DefaultMaxMemoryMB is the soft memory ceiling in MiB until a policy says
	// otherwise. Exceeding it forces a GC and sets the paused flag; it does not
	// stop the agent collecting. What it is compared against is decided by
	// memUsedMB — the anonymous resident size on Linux, the working set on
	// Windows.
	//
	// ★★It reaches the Throttle through resource.New directly, never through
	// SetMemLimitMB, so neither the floor nor the resident-size check sees it
	// (P5-45). Nothing at run time stops it sitting below an endpoint's steady
	// state; TestTheBuiltInDefaultIsAboveEveryMeasuredSteadyState is what does,
	// against the measured table there. ★When that table gains an endpoint
	// that the default does not clear, fix the quantity or the default —
	// do not drop the row.
	DefaultMaxMemoryMB = 150

	// MinMemoryLimitMB is the lowest ceiling a policy may set.
	//
	// ★★It exists because comparing against the CURRENT resident size is not
	// enough, and finding that out is what this constant records. apply_policy
	// can arrive seconds after start-up, when the agent resides at about 47MB
	// (measured: the first self-usage interval after each of the 1.4.48/49/50
	// installs on ENDPOINT-01 read rss_mb 47.2-47.4). A 64MB policy — offered by
	// the admin screen's slider — would therefore be ACCEPTED at that moment
	// and then be permanently exceeded once the agent settled at its steady
	// 103-110MB: a stop-the-world GC every 10 seconds for as long as the policy
	// stood, which is exactly the pathology #1994 removed.
	//
	// 128 is the measured steady state (103-110MB, p75 110.2, max 115.4 over
	// 591 five-minute intervals on 1.4.50) rounded up past its spread. It is a
	// floor on what an operator may CONFIGURE, not a cap on anything: the
	// server's own default is 256MB and the built-in default is 150MB, both
	// well above it. Where an endpoint genuinely resides above 128MB, the
	// resident-size check in SetMemLimitMB refuses more than this constant does.
	//
	// ★One endpoint, one OS when it was set. Since then (P5-45, 2026-12-02):
	// ENDPOINT-01 on 1.4.50-1.4.53 sits at p50 106-120MB (p90 up to 123.5), and the
	// RHEL eBPF endpoint's anonymous resident size — what the ceiling compares
	// on Linux — at 105-109MB. Both are under 128, so the floor still holds;
	// TestTheBuiltInDefaultIsAboveEveryMeasuredSteadyState keeps the default
	// honest against the same table.
	MinMemoryLimitMB = 128

	// sustainedOverLimitTicks is how many consecutive 10-second ticks over the
	// ceiling count as "staying over it" rather than a momentary spike.
	//
	// ★★It exists because #2173's own ledger entry left this open: it fixed
	// exceeding the ceiling in the measured SHAPE (counting eBPF ring-buffer
	// pages a GC can never reclaim), not the fact that **nothing reports an
	// endpoint that keeps exceeding it**. The over-limit transition is logged
	// once and never again, so the RHEL endpoint ip-10-0-0-11 sat over its
	// built-in default for 12 days — 288 of 288 self-usage samples a day,
	// 2026-11-21..12-02 — with a single log line from the first tick to say so.
	//
	// 30 ticks = 5 minutes, which separates the two measured shapes by a wide
	// margin: ENDPOINT-01 trips the ceiling and is back inside ONE tick (0-3
	// samples a day, 2026-11-21..12-01), while the RHEL endpoint was over on
	// every sample for 12 days. ★The gap is wide, but it is a gap between two
	// endpoints, not a measured boundary.
	sustainedOverLimitTicks = 30
)

// Throttle monitors the agent's own memory usage and provides back-pressure
// to collectors when limits are approached.
type Throttle struct {
	// ★atomic: monitorMemory reads this every 10s on its own goroutine while
	// an apply_policy command may be writing it from the command handler.
	maxMemMB atomic.Uint64
	paused   atomic.Bool

	// overRun is how many consecutive 10-second ticks the ceiling has been
	// exceeded. ★atomic because ReportSelfUsage reads it from its own goroutine
	// — which is the point of it existing at all (P5-45's remaining half).
	overRun atomic.Uint64
}

// New creates a Throttle with the given memory ceiling.
func New(maxMemMB uint64) *Throttle {
	t := &Throttle{}
	t.maxMemMB.Store(maxMemMB)
	return t
}

// MemLimitMB reports the ceiling currently in force.
func (t *Throttle) MemLimitMB() uint64 { return t.maxMemMB.Load() }

// SetMemLimitMB replaces the ceiling with an operator's policy value.
//
// ★★It refuses a limit the agent is already at or above, keeps the previous
// one, and returns why. That check is the whole point of doing this on the
// endpoint rather than validating server-side: a limit under the steady-state
// resident size does not cap anything, it just puts the agent permanently over
// the ceiling, which means a stop-the-world runtime.GC() every 10 seconds for
// as long as the policy stands.
//
// That is not hypothetical — it is the pathology #1994 removed. On ENDPOINT-01 the
// old code compared runtime.MemStats.Sys (163MB) against the 150MB ceiling
// while the resident size was 103-110MB, and stayed over for 87 hours straight
// (804 of 806 self-usage intervals, 2026-11-17..20; the flip to 0 of 591 sits
// exactly on the 1.4.48 install at 02:02:18Z). An operator setting 64MB or
// 128MB from the policy screen — both offered by the slider — would recreate it
// by configuration.
//
// The server cannot make the resident-size half of this check: it depends on
// what this endpoint's agent actually resides at, which only this endpoint can
// read. The server's own validation (mem_limit_mb >= 64) is left alone
// deliberately; 64 is below the steady state measured here, so it is not a
// usable floor.
//
// ★The accepted value is written to disk by the caller (SaveMemLimitMB), since
// nothing replays apply_policy and the agent restarts on every update.
//
// ★0 needs no special case, and had one until a mutation proved it dead: with
// an explicit `mb == 0` guard removed, every test still passed, because 0 is at
// or below any resident size and the check below already refuses it. A guard no
// test can distinguish is another declaration with no effect — the thing orders
// 28-32 were about — so it is gone rather than left as reassurance.
func (t *Throttle) SetMemLimitMB(mb uint64) error {
	// ★The constant floor is checked first because the resident-size check
	// below is blind right after start-up: the agent resides at ~47MB then, so
	// a 64MB policy would pass it and become permanently exceeded later.
	//
	// ★The message quotes THIS endpoint's reading, not a number measured on
	// another box. It used to say 「この端末の定常の常駐量は 103〜110MB」, which
	// was ENDPOINT-01 on 1.4.50; by 2026-12-01 that box sat at 106-120MB and the
	// RHEL endpoint at 243-265MB RSS (P5-45) — a refusal claiming to describe
	// "this endpoint" was describing a different one.
	used, measured, _ := t.currentUseMB()
	if mb < MinMemoryLimitMB {
		return fmt.Errorf("メモリ上限 %dMB は下限 %dMB を下回ります（この端末のいまの使用量は %dMB(%s)）。"+
			"起動直後の使用量は定常より小さいので、いま通る値でも定常に達すると上限を超えたままになり、"+
			"10 秒ごとに GC を強制し続けます", mb, uint64(MinMemoryLimitMB), used, measured)
	}
	if mb <= used {
		return fmt.Errorf("メモリ上限 %dMB は現在の使用量 %dMB(%s) 以下です。"+
			"このまま入れると上限を超えたままになり、10 秒ごとに GC を強制し続けます", mb, used, measured)
	}
	t.maxMemMB.Store(mb)
	return nil
}

// currentUseMB reports what the ceiling would compare right now, which quantity
// that is, and the Go runtime's Sys alongside it. Shared by SetMemLimitMB and
// monitorMemory so a limit is checked against the same number that will later
// trip it.
//
// ★It returns goSysMB rather than letting the caller read MemStats again:
// runtime.ReadMemStats stops the world, and this package's whole subject is a
// loop that was stopping it every 10 seconds for 87 hours. One read per tick.
func (t *Throttle) currentUseMB() (usedMB uint64, measured string, goSysMB uint64) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	// A read failure leaves RSSKnown false, which is exactly the fallback case:
	// memUsedMB then uses Sys and says so.
	u, _ := readSelfUsageFn()
	r := memUsedMB(u, ms.Sys)
	return r.usedMB, r.measured, ms.Sys / (1024 * 1024)
}

// overLimit is the ceiling's decision, split out so it can be tested without
// waiting on the 10-second ticker (order 30 measured Go tickers on Windows
// delivering 18-59% of their nominal rate, so a test that needs N ticks is
// flaky by construction).
func (t *Throttle) overLimit(usedMB uint64) bool {
	limit := t.maxMemMB.Load()
	return limit > 0 && usedMB > limit
}

// Start launches the background resource monitor.
// It periodically checks memory usage and sets the paused flag when
// the soft ceiling is exceeded, allowing collectors to back off.
func (t *Throttle) Start(ctx context.Context) {
	go t.monitorMemory(ctx)
}

// IsPaused reports whether the throttle is currently under memory pressure.
func (t *Throttle) IsPaused() bool {
	return t.paused.Load()
}

// SustainedOverLimit reports whether the ceiling has been exceeded for
// sustainedOverLimitTicks consecutive ticks.
//
// ★This is the reporting half of P5-45. `mem_over_limit=true` alone cannot
// separate an endpoint that trips the ceiling and recovers inside one tick
// (ENDPOINT-01: 0-3 samples a day) from one that has been over it for 12 days
// (ip-10-0-0-11, 288 of 288 samples a day) — both printed the same value, so
// only the second one's harm had nothing reporting it.
func (t *Throttle) SustainedOverLimit() bool {
	return t.overRun.Load() >= sustainedOverLimitTicks
}

// OverLimitTicks reports how many consecutive ticks the ceiling has been
// exceeded, so a reader can tell 5 minutes from 12 days.
func (t *Throttle) OverLimitTicks() uint64 { return t.overRun.Load() }

// OverLimitSeconds is OverLimitTicks in seconds — the form both the
// self-usage log line and the heartbeat carry, so the two cannot disagree
// about how long a tick is.
func (t *Throttle) OverLimitSeconds() uint64 { return t.overRun.Load() * 10 }

// noteOverLimit counts one tick over the ceiling and reports whether this is
// the tick that crosses into "staying over it".
//
// ★Split out, like overLimit and memUsedMB, so the crossing can be tested
// without driving a 10-second ticker: order 30 measured Go tickers on Windows
// delivering 18-59% of their nominal rate, so a test needing 30 consecutive
// ticks would take minutes and still be flaky.
func (t *Throttle) noteOverLimit() (crossed bool) {
	return t.overRun.Add(1) == sustainedOverLimitTicks
}

// noteUnderLimit clears the run and reports how many ticks it had reached.
func (t *Throttle) noteUnderLimit() (wasTicks uint64) {
	return t.overRun.Swap(0)
}

// ─── internal ─────────────────────────────────────────────────

// memReading is the number the ceiling compares, and where it came from.
//
// ★The source matters, because the candidates are far apart on a real
// endpoint. Measured on ENDPOINT-01 (1.4.46, 2026-11-18): the process's working set
// was 103-110MB while the Go runtime's Sys was 163MB — 53MB apart, with the
// 150MB ceiling sitting between them (order 32). Measured on the RHEL verify
// endpoint (1.4.52 eBPF, 2026-12-02): RSS 268MB, of which only 105MB anonymous
// — the rest bpf-map ring buffers and the binary (P5-45).
type memReading struct {
	usedMB   uint64
	measured string // "rss_anon", "rss" or "go_sys" — what usedMB is
}

// memUsedMB decides what "memory used" means for the ceiling.
//
// ★★The ceiling's only mechanism is runtime.GC(), so it must compare memory a
// GC can give back. In order of preference:
//
//  1. rss_anon — the anonymous resident size (Linux: statm resident − shared).
//     ★P5-45: on an eBPF endpoint RSS carries ~142MB of bpf-map ring-buffer
//     pages mapped from the kernel, plus the 16MB binary. A GC cannot release
//     either, so comparing RSS against the 150MB built-in default held the
//     RHEL verify endpoint over the ceiling on every 300s sample from
//     2026-11-21 to 2026-12-02 (rss 243-265MB) and forced a GC every 10s.
//     Its anonymous part was 105-109MB: under the default with room to spare.
//  2. rss — the resident size / working set where the platform cannot split it
//     (Windows: a GC-only process with no eBPF, where working set tracked the
//     heap closely enough to trip and recover within one tick — section 31).
//  3. go_sys — the Go runtime's Sys, only when nothing better is readable
//     (macOS, where getrusage offers only the peak). It is address space the
//     runtime obtained and does not come back down; comparing it
//     unconditionally is what order 32 removed (25 hours of forced GC on
//     ENDPOINT-01).
//
// It is split out as a pure function on purpose: the property is arithmetic, so
// testing it must not depend on a 10-second ticker firing (order 30 measured
// Go tickers on Windows delivering 18-59% of their nominal rate).
func memUsedMB(u selfUsage, goSysBytes uint64) memReading {
	const mb = 1024 * 1024
	switch {
	case u.AnonKnown:
		return memReading{usedMB: u.AnonBytes / mb, measured: "rss_anon"}
	case u.RSSKnown:
		return memReading{usedMB: u.RSSBytes / mb, measured: "rss"}
	default:
		return memReading{usedMB: goSysBytes / mb, measured: "go_sys"}
	}
}

func (t *Throttle) monitorMemory(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			usedMB, measured, goSysMB := t.currentUseMB()

			if t.overLimit(usedMB) {
				// ★#2173 fixed "exceeds the ceiling in THIS shape". This is the
				// other half its ledger entry left open: "nothing tells you
				// when it keeps exceeding it". The transition above is logged
				// once and never again, so the RHEL endpoint spent 12 days
				// (288 of 288 samples a day, 11-21..12-02) over its built-in
				// default with one log line from the first tick to show it.
				if t.noteOverLimit() {
					slog.Warn("メモリ上限を超えたままです。GC では戻っていません（収集は止めません）",
						"over_for_s", sustainedOverLimitTicks*10,
						"used_mb", usedMB,
						"limit_mb", t.maxMemMB.Load(),
						"measured", measured,
						"go_sys_mb", goSysMB,
					)
				}
				if !t.paused.Load() {
					t.paused.Store(true)
					// ★The old wording was 「イベント収集を一時抑制します」, which
					// was not true: the paused flag it sets is read only by
					// Acquire, and Acquire is called from no non-test code
					// (P5-38). Say what actually happens — a forced GC — so the
					// next reader does not take this line as evidence that
					// collection backed off.
					//
					// ★Both numbers are logged. They were 53MB apart on a real
					// endpoint, and a line carrying only one of them cannot be
					// read back later to tell which was compared.
					slog.Warn("メモリ使用量が上限を超えました。GC を強制します（収集は止めません）",
						"used_mb", usedMB,
						"limit_mb", t.maxMemMB.Load(),
						"measured", measured,
						"go_sys_mb", goSysMB,
					)
				}
				// Force GC to reclaim memory.
				runtime.GC()
			} else {
				if was := t.noteUnderLimit(); was >= sustainedOverLimitTicks {
					slog.Info("メモリ上限の超過が解消しました",
						"over_for_s", was*10,
						"used_mb", usedMB,
						"measured", measured,
					)
				}
				if t.paused.Load() {
					t.paused.Store(false)
					slog.Info("メモリ使用量が正常範囲に戻りました",
						"used_mb", usedMB,
						"measured", measured,
						"go_sys_mb", goSysMB,
					)
				}
			}
		}
	}
}
