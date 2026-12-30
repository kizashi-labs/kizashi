//go:build darwin

package resource

import (
	"fmt"
	"syscall"
	"time"
)

// readSelfUsage reads this process's CPU time from getrusage.
//
// ★RSS is deliberately left unknown on macOS. getrusage gives ru_maxrss, which
// is the PEAK resident size, not the current one — reporting a peak in a field
// labelled "current" would be a worse answer than no answer, and the interval
// rate this reporter exists for is about now, not about the high-water mark.
// Current RSS needs proc_pidinfo / task_info, which means cgo or a mach call;
// not worth it until someone needs the number on macOS.
func readSelfUsage() (selfUsage, error) {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return selfUsage{}, fmt.Errorf("getrusage(RUSAGE_SELF): %w", err)
	}
	cpu := timevalToDuration(ru.Utime) + timevalToDuration(ru.Stime)
	return selfUsage{CPU: cpu}, nil
}

func timevalToDuration(tv syscall.Timeval) time.Duration {
	return time.Duration(tv.Sec)*time.Second + time.Duration(tv.Usec)*time.Microsecond
}
