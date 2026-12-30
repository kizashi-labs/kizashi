//go:build windows

package resource

import (
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ★GetProcessMemoryInfo is called through psapi.dll by hand because
// golang.org/x/sys/windows (v0.49.0) does not wrap it — there is no
// windows.PROCESS_MEMORY_COUNTERS. Same approach as cmd/etw-cost, which is
// where this struct layout was first mirrored and exercised.
var (
	modPsapi              = windows.NewLazySystemDLL("psapi.dll")
	procGetProcessMemInfo = modPsapi.NewProc("GetProcessMemoryInfo")
)

type processMemoryCounters struct {
	cb                         uint32
	pageFaultCount             uint32
	peakWorkingSetSize         uintptr
	workingSetSize             uintptr
	quotaPeakPagedPoolUsage    uintptr
	quotaPagedPoolUsage        uintptr
	quotaPeakNonPagedPoolUsage uintptr
	quotaNonPagedPoolUsage     uintptr
	pagefileUsage              uintptr
	peakPagefileUsage          uintptr
}

// readSelfUsage reads this process's CPU time and working set from the kernel.
//
// ★Not runtime.ReadMemStats: MemStats.Sys is what the Go runtime obtained from
// the OS, which is neither the working set nor what Task Manager shows. The
// declared 150MB ceiling is described as RSS, so it has to be compared against
// the real working set. (monitorMemory still reads Sys — a separate question,
// see debt ledger P5-38.)
func readSelfUsage() (selfUsage, error) {
	h := windows.CurrentProcess()

	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return selfUsage{}, fmt.Errorf("GetProcessTimes: %w", err)
	}

	// Filetime counts 100-nanosecond ticks. Kernel and user are both this
	// process's own time; neither includes child processes.
	ticks := filetimeTo100ns(kernel) + filetimeTo100ns(user)
	u := selfUsage{CPU: time.Duration(ticks) * 100 * time.Nanosecond}

	var pmc processMemoryCounters
	pmc.cb = uint32(unsafe.Sizeof(pmc))
	r, _, _ := procGetProcessMemInfo.Call(uintptr(h),
		uintptr(unsafe.Pointer(&pmc)), uintptr(pmc.cb))
	if r != 0 {
		u.RSSBytes = uint64(pmc.workingSetSize)
		u.RSSKnown = true
	}
	// ★A failure here is not an error for the caller: CPU is the number order
	// 15 needed, and RSSKnown already says the memory field is absent. Failing
	// the whole read would throw the CPU reading away with it.

	return u, nil
}

func filetimeTo100ns(ft windows.Filetime) int64 {
	return int64(ft.HighDateTime)<<32 | int64(ft.LowDateTime)
}
