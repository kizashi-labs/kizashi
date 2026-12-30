package resource

import (
	"context"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ─── New ─────────────────────────────────────────────────────

func TestNew_StoresTheMemoryCeiling(t *testing.T) {
	for _, mem := range []uint64{DefaultMaxMemoryMB, 200, 0} {
		th := New(mem)
		if th == nil {
			t.Fatal("New returned nil")
		}
		if got := th.MemLimitMB(); got != mem {
			t.Errorf("MemLimitMB() = %v, want %v", got, mem)
		}
	}
}

// ─── IsPaused ────────────────────────────────────────────────

func TestIsPaused_InitiallyFalse(t *testing.T) {
	for _, mem := range []uint64{100, 0} {
		if New(mem).IsPaused() {
			t.Errorf("mem=%v: Throttle should not be paused initially", mem)
		}
	}
}

func TestIsPaused_FollowsTheFlag(t *testing.T) {
	th := New(100)

	th.paused.Store(true)
	if !th.IsPaused() {
		t.Error("IsPaused should return true after storing true")
	}

	th.paused.Store(false)
	if th.IsPaused() {
		t.Error("IsPaused should return false after storing false")
	}
}

// ─── Constants ───────────────────────────────────────────────

func TestDefaultConstants(t *testing.T) {
	if DefaultMaxMemoryMB <= 0 {
		t.Errorf("DefaultMaxMemoryMB = %v, want > 0", DefaultMaxMemoryMB)
	}
}

// ─── Start — smoke test ───────────────────────────────────────

func TestStart_DoesNotPanic(t *testing.T) {
	for _, mem := range []uint64{DefaultMaxMemoryMB, 0} {
		th := New(mem)
		ctx, cancel := context.WithCancel(context.Background())
		th.Start(ctx)
		time.Sleep(5 * time.Millisecond) // let the goroutine start
		cancel()
	}
}

// ─── the removal stays removed ───────────────────────────────

// readPackageSource returns this package's non-test .go source with COMMENTS
// REMOVED, concatenated.
//
// ★Comments are stripped because the gate below bans identifiers, and the
// package doc legitimately names them while explaining why they were removed.
// A gate that reads prose cannot tell "this is here" from "this used to be
// here, and here is why it is not coming back" — and the first version of this
// test failed on its own explanation.
//
// It reads the directory rather than taking a list of filenames: a scan that
// names the files it checks stops seeing the file someone adds next.
func readPackageSource(t *testing.T) string {
	t.Helper()

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	fset := token.NewFileSet()
	var b strings.Builder
	var files []string
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
			continue
		}
		// parser.ParseComments is deliberately NOT passed, so the printed form
		// carries code only. Build tags live in comments too, which is fine:
		// the gate is about what the package does, not which OS does it.
		f, err := parser.ParseFile(fset, filepath.Clean(n), nil, 0)
		if err != nil {
			t.Fatalf("ParseFile %s: %v", n, err)
		}
		if err := printer.Fprint(&b, fset, f); err != nil {
			t.Fatalf("Fprint %s: %v", n, err)
		}
		b.WriteString("\n")
		files = append(files, n)
	}
	if len(files) == 0 {
		t.Fatal("no non-test .go files found; the scan is not reaching this package")
	}
	t.Logf("scanned %d file(s), comments stripped: %s", len(files), strings.Join(files, " "))
	return b.String()
}

// TestNoEventRateCapCameBack is the gate for order 30.
//
// ★A rate cap is easy to re-add in good faith: the config key
// max_events_per_second is still accepted (installers write it), so the next
// reader may well decide to "finish the job" and wire a bucket to it. Three
// measurements say not to — a 1ms Go ticker on Windows delivers 18-59% of its
// nominal rate, the agent takes 7,890-8,165 file events/s during a burst, and
// throttling an ETW consumer loses events rather than saving work (section 27).
//
// This test fails on the SHAPE, not on a name: it looks for a token bucket or
// an Acquire-style gate in this package's non-test source. If a future change
// genuinely needs back-pressure, it has to delete this test and say why — which
// is the point.
func TestNoEventRateCapCameBack(t *testing.T) {
	src := readPackageSource(t)

	for _, banned := range []struct {
		needle string
		why    string
	}{
		{"chan struct{}", "a token bucket channel"},
		{"refillTokens", "the token refill goroutine"},
		{"func (t *Throttle) Acquire", "an Acquire gate on the event path"},
		{"maxRatePS", "an events-per-second field"},
	} {
		if strings.Contains(src, banned.needle) {
			t.Errorf("%s is back (%q). Order 30 removed the event-rate cap after "+
				"measuring that it could not mean what it said; see the package doc "+
				"and debt ledger P5-38 before re-adding it.", banned.why, banned.needle)
		}
	}
}

// TestTheScanReachesThisPackage — a gate that scans nothing is green forever.
func TestTheScanReachesThisPackage(t *testing.T) {
	src := readPackageSource(t)
	if len(src) < 2000 {
		t.Fatalf("scanned only %d bytes of package source; the scan is broken", len(src))
	}
	// Anchors that must be present, so an empty or wrong-directory read fails
	// loudly instead of passing the banned-needle check by reading nothing.
	for _, anchor := range []string{"func New(", "monitorMemory", "ReportSelfUsage"} {
		if !strings.Contains(src, anchor) {
			t.Errorf("%q not found in the scanned source; the scan is not reaching this package", anchor)
		}
	}
}

// ─── what the ceiling measures（順 32） ───────────────────────

// TestTheCeilingComparesResidentSizeNotGoSys is the whole point of order 32.
//
// ★★Measured on ENDPOINT-01 (1.4.46, 2026-11-18T13:40Z): working set 103-110MB,
// Go runtime Sys 163MB, ceiling 150MB. The old code compared Sys, so the agent
// counted itself 13MB OVER a ceiling it was 40-47MB UNDER by the measure the
// config key, the constant's doc and the operator's screen all name — and it
// therefore forced a stop-the-world GC every 10 seconds for 25 hours.
//
// The case below is that endpoint, in numbers.
func TestTheCeilingComparesResidentSizeNotGoSys(t *testing.T) {
	const mb = 1024 * 1024

	live := memUsedMB(selfUsage{RSSBytes: 107 * mb, RSSKnown: true}, 163*mb)
	if live.measured != "rss" {
		t.Errorf("measured = %q: RSS was readable, so the ceiling must not fall back to Go's Sys", live.measured)
	}
	if live.usedMB != 107 {
		t.Errorf("used_mb = %d, want 107 (the working set, not the 163MB of Sys)", live.usedMB)
	}
	if live.usedMB > DefaultMaxMemoryMB {
		t.Errorf("107MB resident must be UNDER the %dMB ceiling; comparing Sys is what "+
			"pinned the real endpoint into a permanent forced-GC loop", uint64(DefaultMaxMemoryMB))
	}
}

// TestTheCeilingStillTripsOnRealPressure — the fix must not make the ceiling
// unreachable. A process genuinely resident above the limit still trips it.
func TestTheCeilingStillTripsOnRealPressure(t *testing.T) {
	const mb = 1024 * 1024

	r := memUsedMB(selfUsage{RSSBytes: 200 * mb, RSSKnown: true}, 100*mb)
	if r.measured != "rss" || r.usedMB != 200 {
		t.Fatalf("got %+v, want 200MB from RSS", r)
	}
	if r.usedMB <= DefaultMaxMemoryMB {
		t.Errorf("200MB resident must be over the %dMB ceiling", uint64(DefaultMaxMemoryMB))
	}
}

// TestTheCeilingFallsBackToGoSysAndSaysSo — on a platform that cannot report
// current RSS (macOS: getrusage gives only the peak, see selfusage_darwin.go)
// the ceiling has to use something. It uses Sys, and `measured` is how the
// caller knows to label the number as a fallback rather than a resident size.
func TestTheCeilingFallsBackToGoSysAndSaysSo(t *testing.T) {
	const mb = 1024 * 1024

	r := memUsedMB(selfUsage{RSSKnown: false}, 163*mb)
	if r.measured != "go_sys" {
		t.Error("RSS was not readable, so this reading is a fallback and must say so")
	}
	if r.usedMB != 163 {
		t.Errorf("used_mb = %d, want 163 (Go's Sys, the only number available)", r.usedMB)
	}
}

// TestAFailedReadIsTreatedAsUnknownNotAsZero — a read error must not look like
// "0 MB resident", which would silence the ceiling entirely. readSelfUsage
// returns a zero selfUsage on failure, so RSSKnown is false and the fallback
// applies; this pins that behaviour.
func TestAFailedReadIsTreatedAsUnknownNotAsZero(t *testing.T) {
	const mb = 1024 * 1024

	// What monitorMemory does with a failed read: `u, _ := readSelfUsageFn()`
	// leaves u zeroed.
	var failed selfUsage
	r := memUsedMB(failed, 200*mb)
	if r.measured != "go_sys" {
		t.Fatal("a zero selfUsage must not be read as a known 0MB resident size")
	}
	if r.usedMB != 200 {
		t.Errorf("used_mb = %d, want 200 (the fallback), not 0", r.usedMB)
	}
}

// ─── the policy's limit（順 33） ──────────────────────────────

// residentMB stubs the resident size the ceiling will read.
func residentMB(t *testing.T, mb uint64) {
	t.Helper()
	prev := readSelfUsageFn
	readSelfUsageFn = func() (selfUsage, error) {
		return selfUsage{RSSBytes: mb * 1024 * 1024, RSSKnown: true}, nil
	}
	t.Cleanup(func() { readSelfUsageFn = prev })
}

// TestThePolicysLimitTakesEffect — order 33 wired mem_limit_mb through to here,
// so the number an operator sets must be the number the ceiling compares.
//
// ★The second half is what makes this more than a setter test: with the policy
// value stored, 200MB resident is UNDER a 256MB ceiling. If SetMemLimitMB drops
// the value on the floor, the default 150 still applies and the same 200MB is
// over it — so the endpoint would force a GC against a limit the operator
// raised.
func TestThePolicysLimitTakesEffect(t *testing.T) {
	residentMB(t, 110) // ENDPOINT-01's steady state

	th := New(DefaultMaxMemoryMB)
	if err := th.SetMemLimitMB(256); err != nil {
		t.Fatalf("256MB is above the 110MB resident size, so it must be accepted: %v", err)
	}
	if got := th.MemLimitMB(); got != 256 {
		t.Fatalf("MemLimitMB() = %d, want 256", got)
	}
	if th.overLimit(200) {
		t.Error("200MB must be under the 256MB the policy set; " +
			"reading 150 here means the policy value never reached the comparison")
	}
	if !th.overLimit(300) {
		t.Error("300MB must still be over the 256MB ceiling")
	}
}

// TestALimitAtOrBelowTheResidentSizeIsRefused — ★the measured rule.
//
// The policy screen's slider offers 64MB and 128MB. On the verify endpoint the
// agent resides at 103-110MB, so 64 (and 100) cannot be honoured: the agent
// would be over the ceiling on every single 10s tick and force a stop-the-world
// GC forever. That is not a cap, it is the pathology #1994 removed — 87 hours
// of it, 804 of 806 self-usage intervals (2026-11-17..20, ENDPOINT-01).
//
// So the endpoint refuses and keeps the previous ceiling. The server cannot
// make this call: the floor is this endpoint's own resident size.
func TestALimitAtOrBelowTheResidentSizeIsRefused(t *testing.T) {
	residentMB(t, 150) // 下限 128 より上の常駐量にして、常駐量の検査だけを測る

	for _, mb := range []uint64{130, 149, 150} { // 150 == resident: also refused
		th := New(DefaultMaxMemoryMB)
		err := th.SetMemLimitMB(mb)
		if err == nil {
			t.Errorf("%dMB is at or below the 150MB resident size and must be refused", mb)
		}
		if got := th.MemLimitMB(); got != DefaultMaxMemoryMB {
			t.Errorf("after a refused %dMB the ceiling must stay at %d, got %d",
				mb, uint64(DefaultMaxMemoryMB), got)
		}
	}
}

// TestALimitBelowTheFloorIsRefusedEvenRightAfterStartup — ★★the hole the
// resident-size check alone leaves, and the reason MinMemoryLimitMB exists.
//
// apply_policy can arrive seconds after start-up, when the agent resides at
// about 47MB (measured: the first self-usage interval after each of the
// 1.4.48/49/50 installs on ENDPOINT-01 read rss_mb 47.2-47.4). At that moment
// 64MB is comfortably ABOVE the resident size, so the resident check accepts
// it — and then the agent settles at its steady 103-110MB and is permanently
// over the ceiling, forcing a stop-the-world GC every 10 seconds for as long
// as the policy stands. That is the pathology #1994 removed, recreated by
// configuration, and the check that was supposed to prevent it would have let
// it through depending on WHEN the policy arrived.
func TestALimitBelowTheFloorIsRefusedEvenRightAfterStartup(t *testing.T) {
	residentMB(t, 47) // 起動直後の実測値

	for _, mb := range []uint64{64, 100, 127} {
		th := New(DefaultMaxMemoryMB)
		if err := th.SetMemLimitMB(mb); err == nil {
			t.Errorf("%dMB は下限 %dMB を下回るので断ること（常駐 47MB より上でも）",
				mb, uint64(MinMemoryLimitMB))
		}
		if got := th.MemLimitMB(); got != DefaultMaxMemoryMB {
			t.Errorf("断った後の上限 = %d, want %d", got, uint64(DefaultMaxMemoryMB))
		}
	}
	// 下限ちょうどは通る（常駐 47MB より上でもある）
	th := New(DefaultMaxMemoryMB)
	if err := th.SetMemLimitMB(MinMemoryLimitMB); err != nil {
		t.Errorf("下限ちょうど（%dMB）は通ること: %v", uint64(MinMemoryLimitMB), err)
	}
}

// TestTheRefusalSaysWhatItCompared — the operator set a number and it did not
// take effect; the log line is the only place that can say why. It has to carry
// both the resident size and which quantity that was, because on a platform
// without RSS the comparison falls back to Go's Sys (selfusage_darwin.go) and
// the two were 53MB apart on a real endpoint.
func TestTheRefusalSaysWhatItCompared(t *testing.T) {
	residentMB(t, 200)

	err := New(DefaultMaxMemoryMB).SetMemLimitMB(150)
	if err == nil {
		t.Fatal("150MB must be refused against a 200MB resident size")
	}
	for _, want := range []string{"150", "200", "rss"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal %q does not mention %q", err, want)
		}
	}
}

// TestAZeroLimitIsRefusedRatherThanDisablingTheCeiling — 0 reaches overLimit as
// "no ceiling at all" (limit > 0 is the guard), so storing one would turn the
// only working limit off from a policy screen that never offered that.
//
// ★It is refused by a check it does not own: 0 is below MinMemoryLimitMB, and
// also at or below any resident size, so either check catches it. An explicit
// `mb == 0` guard was written first and a mutation showed it dead — removing it
// changed no test — so this test is what pins the behaviour. applyPolicyMemLimit
// also skips limitMB <= 0, so an older server that sends no field at all
// changes nothing.
func TestAZeroLimitIsRefusedRatherThanDisablingTheCeiling(t *testing.T) {
	residentMB(t, 110)

	th := New(DefaultMaxMemoryMB)
	if err := th.SetMemLimitMB(0); err == nil {
		t.Error("0 must be refused, not stored as 'no ceiling'")
	}
	if got := th.MemLimitMB(); got != DefaultMaxMemoryMB {
		t.Errorf("ceiling = %d, want the previous %d", got, uint64(DefaultMaxMemoryMB))
	}
	if !th.overLimit(200) {
		t.Error("the ceiling must still be in force after a refused 0")
	}
}
