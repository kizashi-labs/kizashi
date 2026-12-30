//go:build linux

package resource

import (
	"fmt"
	"os"
	"syscall"
	"time"
)

// statmPath is replaceable so the parsing half can be reached from a test
// without a second process. /proc/self is the only pid this file ever reads.
var statmPath = "/proc/self/statm"

// readSelfUsage reads this process's CPU time from getrusage and its resident
// size from /proc/self/statm.
//
// ★statm rather than /proc/self/status: statm is one short line of numbers and
// is always present, while the VmRSS line in status is absent for processes
// with no user-space mapping (internal/collector learned this the hard way —
// see memState). This process always has one, but the cheaper file also avoids
// scanning ~60 lines every interval.
func readSelfUsage() (selfUsage, error) {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return selfUsage{}, fmt.Errorf("getrusage(RUSAGE_SELF): %w", err)
	}

	// ru_utime + ru_stime. RUSAGE_SELF covers this process's threads only, not
	// reaped children — which is what we want: the agent is measured, not
	// whatever it shelled out to.
	cpu := timevalToDuration(ru.Utime) + timevalToDuration(ru.Stime)
	u := selfUsage{CPU: cpu}

	if st, ok := readStatm(); ok {
		u.RSSBytes = st.RSS
		u.RSSKnown = true
		// ★The ceiling compares this, not RSS: see statmReading (P5-45).
		u.AnonBytes = st.Anon
		u.AnonKnown = true
	}
	// ★statm being unreadable is not an error for the caller: CPU is the
	// number order 15 needed, and RSSKnown already says the field is absent.

	return u, nil
}

func timevalToDuration(tv syscall.Timeval) time.Duration {
	return time.Duration(tv.Sec)*time.Second + time.Duration(tv.Usec)*time.Microsecond
}

// readStatm returns the resident set size and its anonymous part, in bytes.
// The arithmetic lives in parseStatm (statm.go) so it is testable off Linux.
func readStatm() (statmReading, bool) {
	b, err := os.ReadFile(statmPath) // #nosec G304 -- /proc/self/statm, replaced only in tests
	if err != nil {
		return statmReading{}, false
	}
	return parseStatm(string(b), uint64(os.Getpagesize()))
}
