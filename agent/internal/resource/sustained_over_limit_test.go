package resource

import (
	"strings"
	"testing"
)

// P5-45's remaining half. #2173 fixed exceeding the ceiling in the measured
// SHAPE — the comparison counted 142MB of eBPF ring-buffer pages a GC can never
// reclaim — and its ledger entry says in as many words:
//
//	★まだ鳴らない。上限を常時超えている端末を拾う検査は無い（ログの 1 行だけ）。
//	直したのは「この形で超える」ことで、「超え続けたら知らせる」ことではない
//
// These tests are that second thing. ★They drive noteOverLimit directly: the
// real loop is a 10-second ticker, and order 30 measured Go tickers on Windows
// delivering 18-59% of their nominal rate, so "the 30th consecutive tick"
// cannot be expressed in a test that finishes.

// ─── the two measured shapes ─────────────────────────────────

// ★ENDPOINT-01, 2026-11-21..12-01: the ceiling is tripped 0-3 times a day and the
// next tick is already back under it (section 31). That must not be reported as
// staying over the ceiling.
func TestAMomentarySpikeIsNotReportedAsStayingOverTheCeiling(t *testing.T) {
	th := New(DefaultMaxMemoryMB)

	for i := 0; i < 50; i++ {
		if crossed := th.noteOverLimit(); crossed {
			t.Fatalf("trip %d: a single tick over the ceiling must not cross "+
				"into sustained", i)
		}
		if th.SustainedOverLimit() {
			t.Fatalf("trip %d: SustainedOverLimit() = true after one tick", i)
		}
		th.noteUnderLimit() // back under on the next tick
		if th.OverLimitTicks() != 0 {
			t.Fatalf("trip %d: the run must reset once back under the ceiling", i)
		}
	}
}

// ★ip-10-0-0-11, 2026-11-21..12-02: over the ceiling on 288 of 288 samples a
// day for 12 days, with ONE log line from the first tick to say so.
func TestStayingOverTheCeilingIsReported(t *testing.T) {
	th := New(DefaultMaxMemoryMB)

	for i := 1; i < sustainedOverLimitTicks; i++ {
		if th.noteOverLimit() {
			t.Fatalf("tick %d of %d crossed early", i, sustainedOverLimitTicks)
		}
		if th.SustainedOverLimit() {
			t.Fatalf("tick %d: SustainedOverLimit() = true before %d ticks",
				i, sustainedOverLimitTicks)
		}
	}

	if !th.noteOverLimit() {
		t.Errorf("tick %d must cross into sustained (that is the one line that "+
			"says a ceiling is not coming back)", sustainedOverLimitTicks)
	}
	if !th.SustainedOverLimit() {
		t.Error("SustainedOverLimit() = false after staying over the ceiling")
	}
}

// ★The crossing says it once, not on every tick. The 10-second loop saying it
// 8,640 times a day for 12 days is the noise this reports instead of, not an
// improvement on it.
func TestTheCrossingIsReportedOnceNotEveryTick(t *testing.T) {
	th := New(DefaultMaxMemoryMB)

	crossings := 0
	// 12 days of the real loop would be 103,680 ticks; 500 is enough to show
	// the shape without the test taking any time.
	for i := 0; i < 500; i++ {
		if th.noteOverLimit() {
			crossings++
		}
	}
	if crossings != 1 {
		t.Errorf("crossed %d times in 500 ticks, want exactly 1", crossings)
	}
	if got := th.OverLimitTicks(); got != 500 {
		t.Errorf("OverLimitTicks() = %d, want 500: a reader must be able to "+
			"tell 5 minutes from 12 days, which `mem_over_limit=true` cannot", got)
	}
}

// Recovery reports how long it had been over, so the line that closes the
// episode carries the duration the opening line could not know.
func TestRecoveryReportsHowLongItWasOver(t *testing.T) {
	th := New(DefaultMaxMemoryMB)
	for i := 0; i < 42; i++ {
		th.noteOverLimit()
	}
	if was := th.noteUnderLimit(); was != 42 {
		t.Errorf("noteUnderLimit() = %d, want 42", was)
	}
	if th.SustainedOverLimit() {
		t.Error("SustainedOverLimit() = true after recovery")
	}
	if got := th.OverLimitTicks(); got != 0 {
		t.Errorf("OverLimitTicks() = %d after recovery, want 0", got)
	}
}

// ─── the threshold separates the two measurements ────────────

// ★A guard on the constant itself. The two measured shapes are 1 tick and
// 103,680 ticks apart; a threshold at 1 would report every ENDPOINT-01 spike, and
// one above a day would have stayed silent through the 12 days.
func TestTheThresholdSitsBetweenTheTwoMeasuredShapes(t *testing.T) {
	const (
		longestMeasuredSpikeTicks = 1    // ENDPOINT-01: back under on the next tick
		shortestStuckRunTicks     = 8640 // ip-10-0-0-11: a full day of samples
	)
	if sustainedOverLimitTicks <= longestMeasuredSpikeTicks {
		t.Errorf("sustainedOverLimitTicks = %d: at or below the measured spike "+
			"length, so every ENDPOINT-01 trip would be reported as stuck",
			sustainedOverLimitTicks)
	}
	if sustainedOverLimitTicks >= shortestStuckRunTicks {
		t.Errorf("sustainedOverLimitTicks = %d: a whole day of being over the "+
			"ceiling would pass unreported", sustainedOverLimitTicks)
	}
}

// ─── the reporting reaches the line ──────────────────────────

// ★Without this the whole change is invisible: the crossing is one log line,
// and one log line is exactly what P5-45 already had.
func TestTheSelfUsageLineCarriesHowLongItHasBeenOver(t *testing.T) {
	src := readPackageSource(t)
	// The anchor guards the scan itself — a read that returned nothing would
	// pass the needle checks below by checking no source at all.
	if !strings.Contains(src, "ReportSelfUsage") {
		t.Fatal("the package scan is not reaching selfusage.go")
	}
	for _, key := range []string{"mem_over_limit_s", "mem_over_limit_sustained"} {
		if !strings.Contains(src, key) {
			t.Errorf("the self-usage line does not report %s; an endpoint over "+
				"its ceiling for 12 days then looks like one over it for 10 "+
				"seconds, which is what P5-45 recorded", key)
		}
	}
}
