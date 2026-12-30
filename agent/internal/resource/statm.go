package resource

import (
	"strconv"
	"strings"
)

// statmReading is what /proc/self/statm says about this process, in bytes.
//
// ★Two numbers, because they answer two questions (P5-45):
//
//   - RSS is everything resident. It is what the self-usage line reports as
//     rss_mb and what operators compare against `ps`/`top`.
//   - Anon is RSS minus statm's "shared" field (RssFile + RssShmem). That is
//     the part a forced GC can actually give back, and so the only part the
//     memory ceiling should be compared against.
//
// The difference is not small on an eBPF endpoint. Measured on the RHEL verify
// endpoint (ip-10-0-0-11, v1.4.52 `-tags=ebpf,prevention`, 2026-12-02):
//
//	statm         388916 66977 40608 1897 0 61514 0   (4KiB pages)
//	VmRSS         267,964 kB
//	RssAnon       105,532 kB
//	RssFile       162,432 kB  = 40608 pages exactly
//	  of which    145,704 kB  anon_inode:bpf-map (the ring-buffer mmaps)
//	               15,764 kB  the agent binary itself
//
// The 142MB of bpf-map pages are kernel memory mapped into the process. No
// amount of runtime.GC() releases them, so comparing RSS against the 150MB
// built-in ceiling put that endpoint permanently over it — every 300s sample
// from 2026-11-21 to 2026-12-02 read mem_over_limit=true — and forced a
// stop-the-world GC every 10 seconds the whole time, for nothing.
type statmReading struct {
	RSS  uint64
	Anon uint64
}

// parseStatm reads statm's resident (2nd) and shared (3rd) fields.
//
// statm counts PAGES, not bytes or kB; the caller passes the page size rather
// than this function assuming 4KiB (arm64 kernels with 64KiB pages would be out
// by 16x).
//
// It is split from the file read so the arithmetic is testable on every OS —
// the CI matrix runs this package on Windows too, where /proc does not exist.
func parseStatm(s string, pageSize uint64) (statmReading, bool) {
	fields := strings.Fields(s)
	if len(fields) < 3 || pageSize == 0 {
		return statmReading{}, false
	}
	resident, errR := strconv.ParseUint(fields[1], 10, 64)
	shared, errS := strconv.ParseUint(fields[2], 10, 64)
	if errR != nil || errS != nil || shared > resident {
		return statmReading{}, false
	}
	return statmReading{
		RSS:  resident * pageSize,
		Anon: (resident - shared) * pageSize,
	}, true
}
