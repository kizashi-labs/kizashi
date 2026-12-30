package resource

import (
	"strings"
	"testing"
	"time"
)

// ─── the built-in default against measured endpoints（P5-45） ─────────────

// rhelStatm is /proc/<agent>/statm on the RHEL verify endpoint
// (ip-10-0-0-11, v1.4.52 `-tags=ebpf,prevention`, 2 vCPU, 4KiB pages),
// read 2026-12-02T01:14:21Z alongside /proc/<agent>/status:
//
//	VmRSS 267,964 kB / RssAnon 105,532 kB / RssFile 162,432 kB
//
// statm's shared field (40608 pages = 162,432 kB) is RssFile to the kB, and
// smaps put 145,704 kB of that in `anon_inode:bpf-map` mappings.
const rhelStatm = "388916 66977 40608 1897 0 61514 0\n"

// TestParseStatmSeparatesWhatAGCCanRelease — the arithmetic on a real line.
func TestParseStatmSeparatesWhatAGCCanRelease(t *testing.T) {
	st, ok := parseStatm(rhelStatm, 4096)
	if !ok {
		t.Fatal("a real statm line must parse")
	}
	if want := uint64(66977) * 4096; st.RSS != want {
		t.Errorf("RSS = %d, want %d (resident pages × page size)", st.RSS, want)
	}
	if want := uint64(66977-40608) * 4096; st.Anon != want {
		t.Errorf("Anon = %d, want %d (resident − shared)", st.Anon, want)
	}
	// Cross-check against the kernel's own split from the same moment: the two
	// files were read within the same second, so they agree to a few pages.
	const rssAnonKB = 105532
	if got := st.Anon / 1024; got+64 < rssAnonKB || got > rssAnonKB+64 {
		t.Errorf("Anon = %d kB, but /proc/status said RssAnon %d kB", got, rssAnonKB)
	}
}

func TestParseStatmRefusesWhatItCannotRead(t *testing.T) {
	for _, in := range []string{"", "1 2", "1 x 3", "1 2 x", "1 2 3"} {
		// "1 2 3": shared > resident cannot be a real reading; an underflowed
		// Anon would read as ~16 EiB and pin the ceiling on.
		if _, ok := parseStatm(in, 4096); ok {
			t.Errorf("parseStatm(%q) = ok; must report that it could not read", in)
		}
	}
	if _, ok := parseStatm(rhelStatm, 0); ok {
		t.Error("a zero page size must not yield a reading")
	}
}

// measuredSteadyState is one endpoint's steady memory use, as the ceiling
// would read it. Rows are measurements, never estimates; say where each came
// from.
type measuredSteadyState struct {
	name  string
	usage selfUsage
}

func measuredSteadyStates(t *testing.T) []measuredSteadyState {
	t.Helper()
	const kb, mb = 1024, 1024 * 1024
	st, ok := parseStatm(rhelStatm, 4096)
	if !ok {
		t.Fatal("rhelStatm must parse")
	}
	return []measuredSteadyState{
		{
			// agent.log self-usage lines, 288/day: p90 by day peaked at
			// 123.5MB on 2026-11-29 (p50 106-120 from 11-21 to 12-01, after
			// #1994). Working set — Windows cannot split it, so the ceiling
			// compares all of it.
			name:  "ENDPOINT-01 Windows 1.4.50-1.4.53 working set p90 (2026-11-21..12-01)",
			usage: selfUsage{RSSBytes: 1235 * mb / 10, RSSKnown: true},
		},
		{
			name: "RHEL ip-10-0-0-11 1.4.52 eBPF statm (2026-12-02T01:14Z)",
			usage: selfUsage{RSSBytes: st.RSS, RSSKnown: true,
				AnonBytes: st.Anon, AnonKnown: true},
		},
		{
			// The larger of the two /proc/status readings taken that morning.
			name: "RHEL ip-10-0-0-11 1.4.52 eBPF /proc/status (2026-12-02T01:1xZ)",
			usage: selfUsage{RSSBytes: 271544 * kb, RSSKnown: true,
				AnonBytes: 109112 * kb, AnonKnown: true},
		},
	}
}

// TestTheBuiltInDefaultIsAboveEveryMeasuredSteadyState — ★★P5-45.
//
// DefaultMaxMemoryMB reaches the Throttle through resource.New, so the floor
// and the resident-size check in SetMemLimitMB — the two guards against a
// ceiling below the steady state — never see it. An endpoint with no policy
// assigned simply runs under it. On the RHEL verify endpoint that meant every
// 300s sample from 2026-11-21 to 2026-12-02 read mem_over_limit=true and a GC
// was forced every 10 seconds throughout, because the ceiling compared an RSS
// of 243-265MB that was 142MB eBPF ring buffers no GC can release.
//
// This is the run-time check that does not exist, run against what was
// measured: for every endpoint in the table, what the ceiling would compare
// must sit under the default with 20% to spare. ★The margin is deliberate:
// ENDPOINT-01's p90 drifted from 112 to 123.5MB over November, and the point is to
// go red while it is drifting, not after it has crossed.
func TestTheBuiltInDefaultIsAboveEveryMeasuredSteadyState(t *testing.T) {
	const goSys = 174 * 1024 * 1024 // the largest go_sys_mb logged on RHEL; unused when RSS is known
	for _, row := range measuredSteadyStates(t) {
		r := memUsedMB(row.usage, goSys)
		if r.usedMB*12/10 > DefaultMaxMemoryMB {
			t.Errorf("%s: the ceiling compares %dMB (%s); with 20%% headroom that needs "+
				"more than the built-in %dMB. An endpoint with no policy would be "+
				"permanently over it and force a GC every 10s — fix the compared "+
				"quantity or the default, do not drop this row",
				row.name, r.usedMB, r.measured, uint64(DefaultMaxMemoryMB))
		}
		if New(DefaultMaxMemoryMB).overLimit(r.usedMB) {
			t.Errorf("%s: %dMB (%s) is over the built-in ceiling", row.name, r.usedMB, r.measured)
		}
	}
}

// TestTheTableStillHoldsTheShapeThatWasBroken — the test above is only worth
// something if the table contains a row the OLD comparison would have failed.
// If someone replaces the RHEL rows with a box whose RSS is small, the default
// test goes on passing while no longer guarding anything.
func TestTheTableStillHoldsTheShapeThatWasBroken(t *testing.T) {
	found := false
	for _, row := range measuredSteadyStates(t) {
		if row.usage.RSSKnown && row.usage.RSSBytes/(1024*1024) > DefaultMaxMemoryMB && row.usage.AnonKnown {
			found = true
		}
	}
	if !found {
		t.Error("no row has RSS above the default with a smaller anonymous part; " +
			"the default test would no longer notice the ceiling going back to comparing RSS")
	}
}

// TestTheCeilingComparesAnonWhereItIsKnown — the mechanism is runtime.GC(), so
// the ceiling compares what a GC can release.
func TestTheCeilingComparesAnonWhereItIsKnown(t *testing.T) {
	const mb = 1024 * 1024
	r := memUsedMB(selfUsage{RSSBytes: 265 * mb, RSSKnown: true, AnonBytes: 106 * mb, AnonKnown: true}, 174*mb)
	if r.measured != "rss_anon" || r.usedMB != 106 {
		t.Errorf("got %+v, want 106MB from rss_anon (not the 265MB RSS of which 142MB is bpf-map)", r)
	}
	// And it still trips when the anonymous part itself grows: a heap leak
	// lands there, which is what the ceiling is for.
	r = memUsedMB(selfUsage{RSSBytes: 400 * mb, RSSKnown: true, AnonBytes: 250 * mb, AnonKnown: true}, 174*mb)
	if !New(DefaultMaxMemoryMB).overLimit(r.usedMB) {
		t.Errorf("250MB anonymous must be over the %dMB ceiling", uint64(DefaultMaxMemoryMB))
	}
}

// TestTheRefusalQuotesThisEndpointsReading — the floor's refusal used to say
// 「この端末の定常の常駐量は 103〜110MB」, which was ENDPOINT-01 on 1.4.50 and true of
// neither verify endpoint by December. It must quote what this endpoint reads.
func TestTheRefusalQuotesThisEndpointsReading(t *testing.T) {
	residentMB(t, 47)
	err := New(DefaultMaxMemoryMB).SetMemLimitMB(64)
	if err == nil {
		t.Fatal("64MB is under the floor and must be refused")
	}
	msg := err.Error()
	if !strings.Contains(msg, "47MB(rss)") {
		t.Errorf("refusal must quote this endpoint's reading (47MB, rss): %s", msg)
	}
	if strings.Contains(msg, "103") {
		t.Errorf("refusal still quotes another endpoint's number: %s", msg)
	}
}

func TestTheAnonymousPartIsReportedBesideRSS(t *testing.T) {
	recs := capture(t, func() {
		New(DefaultMaxMemoryMB).logSelfUsage(
			selfUsage{CPU: time.Second, RSSBytes: 264 * 1024 * 1024, RSSKnown: true,
				AnonBytes: 106 * 1024 * 1024, AnonKnown: true},
			time.Second, time.Second/2)
	})
	found := false
	for _, r := range recs {
		if r["msg"] != "エージェント自身の資源使用量" {
			continue
		}
		found = true
		if got := num(t, r, "rss_anon_mb"); got != 106 {
			t.Errorf("rss_anon_mb = %v, want 106", got)
		}
		if got := num(t, r, "rss_mb"); got != 264 {
			t.Errorf("rss_mb = %v, want 264 (still the whole resident size)", got)
		}
	}
	if !found {
		t.Fatalf("no usage report was logged (%v)", recs)
	}
}
