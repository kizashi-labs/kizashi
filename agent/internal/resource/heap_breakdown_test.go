package resource

import (
	"runtime"
	"testing"
	"time"
)

// TestSelfUsageLineCarriesTheHeapBreakdown pins the keys a reader needs to tell
// "something holds the memory" from "the runtime has not returned it" — the
// question RSS alone could not answer on ENDPOINT-01 (2026-12-15).
func TestSelfUsageLineCarriesTheHeapBreakdown(t *testing.T) {
	const mb = 1024 * 1024
	prev := readHeapBreakdownFn
	readHeapBreakdownFn = func() heapBreakdown {
		return heapBreakdown{Live: 45 * mb, Goal: 90 * mb, Objects: 50 * mb, Unused: 3 * mb,
			Free: 7 * mb, Released: 120 * mb, GoTotal: 180 * mb, Known: true}
	}
	t.Cleanup(func() { readHeapBreakdownFn = prev })

	recs := capture(t, func() {
		New(DefaultMaxMemoryMB).logSelfUsage(selfUsage{RSSBytes: 100 * mb, RSSKnown: true}, 10*time.Second, 0)
	})
	if len(recs) != 1 {
		t.Fatalf("want 1 record, got %d", len(recs))
	}
	want := map[string]float64{
		"heap_live_mb": 45, "heap_goal_mb": 90, "heap_objects_mb": 50, "heap_unused_mb": 3,
		"heap_free_mb": 7, "heap_released_mb": 120, "go_total_mb": 180,
	}
	for k, v := range want {
		if got := num(t, recs[0], k); got != v {
			t.Errorf("%s = %v, want %v", k, got, v)
		}
	}
}

// TestUnknownHeapBreakdownIsOmittedNotZero: a zero heap_live_mb would read as
// "nothing is live", so an unreadable breakdown must leave the keys out.
func TestUnknownHeapBreakdownIsOmittedNotZero(t *testing.T) {
	prev := readHeapBreakdownFn
	readHeapBreakdownFn = func() heapBreakdown { return heapBreakdown{} }
	t.Cleanup(func() { readHeapBreakdownFn = prev })

	recs := capture(t, func() {
		New(DefaultMaxMemoryMB).logSelfUsage(selfUsage{}, 10*time.Second, 0)
	})
	for _, k := range []string{"heap_live_mb", "heap_free_mb", "heap_released_mb"} {
		if _, ok := recs[0][k]; ok {
			t.Errorf("%s is present although the breakdown was not read", k)
		}
	}
}

// TestRealHeapBreakdownIsReadable runs against this Go's runtime/metrics: every
// metric name must be known (a renamed metric would silently drop the whole
// breakdown), and the numbers must hang together.
func TestRealHeapBreakdownIsReadable(t *testing.T) {
	keep := make([]byte, 8<<20) // something live
	runtime.GC()
	h := readHeapBreakdown()
	runtime.KeepAlive(keep)
	if !h.Known {
		t.Fatalf("runtime/metrics did not return every heap metric; a name in heapMetricNames is unknown to this Go")
	}
	if h.Live < 8<<20 {
		t.Errorf("heap live = %d bytes, want at least the 8MB held live", h.Live)
	}
	if h.GoTotal < h.Objects+h.Free {
		t.Errorf("go total %d < objects %d + free %d", h.GoTotal, h.Objects, h.Free)
	}
}
