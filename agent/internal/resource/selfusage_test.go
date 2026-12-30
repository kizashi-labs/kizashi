package resource

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

// syncWriter serialises writes and reads of the captured log.
//
// ★The reporter logs from its own goroutine while the test reads the buffer, so
// an unguarded bytes.Buffer here is a data race — `go test -race` (which CI
// runs) fails on it, and without -race it silently drops records instead,
// which reads like the reporter not reporting.
type syncWriter struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (w *syncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *syncWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

// capture swaps the default logger for one writing JSON lines into a buffer and
// returns the parsed records. slog's JSON handler is used rather than a custom
// one so the assertions are on the values that actually reach the log.
func capture(t *testing.T, body func()) []map[string]any {
	t.Helper()

	w := &syncWriter{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	body()

	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(w.String()), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("log line is not JSON: %q (%v)", line, err)
		}
		out = append(out, rec)
	}
	return out
}

func num(t *testing.T, rec map[string]any, key string) float64 {
	t.Helper()
	v, ok := rec[key]
	if !ok {
		t.Fatalf("%q is absent from %v", key, rec)
	}
	f, ok := v.(float64)
	if !ok {
		t.Fatalf("%q = %v (%T), want a number", key, v, v)
	}
	return f
}

// ─── the property that matters ────────────────────────────────

// TestTheReportedRateIsPerIntervalNotCumulative is the whole reason this
// reporter exists in this shape.
//
// ★A cumulative total lets a quiet hour dilute a burst until it disappears, and
// the mistake looks right: the number goes up every interval, so it reads like
// a working counter.
//
// ★★This test does NOT run the reporter's loop. Two earlier versions did, and
// both were flaky on a loaded Windows box for the reason order 30 measured: a
// Go ticker there delivers 18-59% of its nominal rate, and under load far less
// — observed 1 tick where 12 were asked (2026-11-18, with Docker and two Go
// builds running). A test that needs N ticks to prove an arithmetic property is
// testing the scheduler. The property lives in logSelfUsage, so call that.
func TestTheReportedRateIsPerIntervalNotCumulative(t *testing.T) {
	const (
		interval = 10 * time.Second
		perIv    = 2 * time.Second // 2s of CPU per 10s interval = 200 ms/s
	)

	// Same interval, same CPU burned during it, but the process is further and
	// further along: 1 interval in, then 100. A per-interval rate must not
	// move; dividing the lifetime total by one interval climbs 100x.
	recs := capture(t, func() {
		th := New(DefaultMaxMemoryMB)
		th.logSelfUsage(selfUsage{CPU: perIv}, interval, perIv)
		th.logSelfUsage(selfUsage{CPU: 100 * perIv}, interval, perIv)
	})

	var rates []float64
	for _, r := range recs {
		if r["msg"] == "エージェント自身の資源使用量" {
			rates = append(rates, num(t, r, "cpu_ms_per_s"))
		}
	}
	if len(rates) != 2 {
		t.Fatalf("want 2 reports, got %d (%v)", len(rates), recs)
	}
	for i, got := range rates {
		if got < 199 || got > 201 {
			t.Errorf("report %d: cpu_ms_per_s = %v, want 200 (2s of CPU in a 10s "+
				"interval). A number near 20,000 means the lifetime total was "+
				"divided by one interval.", i, got)
		}
	}
	if rates[0] != rates[1] {
		t.Errorf("the rate moved from %v to %v while the per-interval cost was "+
			"identical — this is reporting a cumulative total", rates[0], rates[1])
	}
}

// TestTheFirstReportCoversOneIntervalNotTheProcessLifetime guards the baseline
// read. Without the read before the loop, the first report would attribute all
// CPU since process start to one interval and print a wild rate.
func TestTheFirstReportCoversOneIntervalNotTheProcessLifetime(t *testing.T) {
	// A process that has already burned 10 minutes of CPU before the reporter
	// starts, and burns nothing afterwards.
	prev := readSelfUsageFn
	readSelfUsageFn = func() (selfUsage, error) {
		return selfUsage{CPU: 10 * time.Minute}, nil
	}
	t.Cleanup(func() { readSelfUsageFn = prev })

	// ★This one does need the loop: the property is what the FIRST report
	// covers, which only the loop can produce. So it asks for one tick and
	// waits long enough that a Windows ticker under load still delivers it
	// (order 30: 18-59% of nominal, and less when the box is busy).
	recs := capture(t, func() {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			New(DefaultMaxMemoryMB).ReportSelfUsage(ctx, 20*time.Millisecond)
			close(done)
		}()
		time.Sleep(1500 * time.Millisecond)
		cancel()
		<-done
	})

	found := false
	for _, r := range recs {
		if r["msg"] != "エージェント自身の資源使用量" {
			continue
		}
		found = true
		if got := num(t, r, "cpu_ms_per_s"); got != 0 {
			t.Errorf("cpu_ms_per_s = %v, want 0: the process burned no CPU during "+
				"the interval, so the 10 minutes it burned BEFORE the reporter "+
				"started must not be attributed to it", got)
		}
	}
	if !found {
		t.Fatalf("no usage report was logged (%v)", recs)
	}
}

// TestAnUnknownRSSIsOmittedRatherThanReportedAsZero — "0 MB resident" is not a
// state a live process can be in, so a platform that cannot read current RSS
// (macOS, where getrusage only offers the peak) must leave the field out.
func TestAnUnknownRSSIsOmittedRatherThanReportedAsZero(t *testing.T) {
	// The loop is not involved: this is about the shape of the line, and
	// depending on a ticker here only buys flakiness (see the note on
	// TestTheReportedRateIsPerIntervalNotCumulative).
	recs := capture(t, func() {
		New(DefaultMaxMemoryMB).logSelfUsage(
			selfUsage{CPU: time.Second, RSSKnown: false}, time.Second, time.Second/2)
	})

	for _, r := range recs {
		if r["msg"] != "エージェント自身の資源使用量" {
			continue
		}
		if _, present := r["rss_mb"]; present {
			t.Errorf("rss_mb = %v was reported although RSS is unknown", r["rss_mb"])
		}
	}
}

func TestAKnownRSSIsReportedInMB(t *testing.T) {
	// Same reasoning as above: no ticker needed to check a field.
	recs := capture(t, func() {
		New(DefaultMaxMemoryMB).logSelfUsage(
			selfUsage{CPU: time.Second, RSSBytes: 64 * 1024 * 1024, RSSKnown: true},
			time.Second, time.Second/2)
	})

	found := false
	for _, r := range recs {
		if r["msg"] != "エージェント自身の資源使用量" {
			continue
		}
		found = true
		if got := num(t, r, "rss_mb"); got != 64 {
			t.Errorf("rss_mb = %v, want 64", got)
		}
	}
	if !found {
		t.Fatalf("no usage report was logged (%v)", recs)
	}
}

// TestBothCPUPercentagesAreReported — 24 節's recurring confusion: 33% of one
// core is 16.5% of a 2 vCPU box. A line with only one of the two is read as
// whichever the reader had in mind.
func TestBothCPUPercentagesAreReported(t *testing.T) {
	prev := readSelfUsageFn
	readSelfUsageFn = func() (selfUsage, error) { return selfUsage{}, nil }
	t.Cleanup(func() { readSelfUsageFn = prev })

	recs := capture(t, func() { New(DefaultMaxMemoryMB).logSelfUsage(selfUsage{}, time.Second, 330*time.Millisecond) })
	if len(recs) != 1 {
		t.Fatalf("want 1 record, got %d (%v)", len(recs), recs)
	}
	r := recs[0]

	if got := num(t, r, "cpu_pct_one_core"); got < 32.9 || got > 33.1 {
		t.Errorf("cpu_pct_one_core = %v, want ~33", got)
	}
	cores := num(t, r, "cores")
	if cores < 1 {
		t.Fatalf("cores = %v, want >= 1", cores)
	}
	box := num(t, r, "cpu_pct_box")
	if want := 33.0 / cores; box < want-0.2 || box > want+0.2 {
		t.Errorf("cpu_pct_box = %v, want ~%v (33%% of one core on %v cores)", box, want, cores)
	}
	if got := num(t, r, "interval_s"); got != 1 {
		t.Errorf("interval_s = %v, want 1", got)
	}
}

// TestAReadThatNeverWorksIsSaidOnceAndStops — a reporter that logs the same
// failure every interval forever teaches readers to skip the line.
func TestAReadThatNeverWorksIsSaidOnceAndStops(t *testing.T) {
	calls := 0
	prev := readSelfUsageFn
	readSelfUsageFn = func() (selfUsage, error) {
		calls++
		return selfUsage{}, context.DeadlineExceeded
	}
	t.Cleanup(func() { readSelfUsageFn = prev })

	recs := capture(t, func() {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		New(DefaultMaxMemoryMB).ReportSelfUsage(ctx, 10*time.Millisecond) // must return on its own
	})

	if calls != 1 {
		t.Errorf("read was attempted %d times, want 1: the baseline read failed, so "+
			"there is nothing to difference against", calls)
	}
	if len(recs) != 1 {
		t.Fatalf("want exactly 1 log line, got %d (%v)", len(recs), recs)
	}
}

func TestAZeroIntervalReportsNothing(t *testing.T) {
	prev := readSelfUsageFn
	readSelfUsageFn = func() (selfUsage, error) {
		t.Error("the reader must not be called for a zero interval")
		return selfUsage{}, nil
	}
	t.Cleanup(func() { readSelfUsageFn = prev })

	New(DefaultMaxMemoryMB).ReportSelfUsage(context.Background(), 0) // must not block, must not panic
}

// ─── the real reader, on whatever OS this is ──────────────────

// TestTheRealReaderReportsNonZeroCPU is the one test that touches the OS. It
// does not assert a value — it asserts that the platform file is wired up at
// all, which is what breaks when a build tag is wrong.
func TestTheRealReaderReportsNonZeroCPU(t *testing.T) {
	before, err := readSelfUsage()
	if err != nil {
		t.Fatalf("readSelfUsage: %v", err)
	}

	// Burn a little CPU so the delta is not a rounding artefact.
	deadline := time.Now().Add(80 * time.Millisecond)
	x := 0
	for time.Now().Before(deadline) {
		x++
	}
	_ = x

	after, err := readSelfUsage()
	if err != nil {
		t.Fatalf("readSelfUsage (second): %v", err)
	}
	if after.CPU <= before.CPU {
		t.Errorf("CPU did not advance across a busy loop: %v -> %v", before.CPU, after.CPU)
	}
	if after.RSSKnown && after.RSSBytes == 0 {
		t.Error("RSSKnown is true but RSSBytes is 0 — a live process is resident somewhere")
	}
}
