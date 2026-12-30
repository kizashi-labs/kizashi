package resource

import (
	"strconv"
	"strings"

	"github.com/edr-platform/agent/internal/statedir"
)

// ★Why the accepted ceiling is written to disk.
//
// apply_policy arrives once, when an operator assigns the policy. Nothing on
// the server replays it: EnqueueApplyPolicy is called from exactly one place
// (AgentPolicyHandler.Assign) and there is no endpoint for an agent to fetch
// its own policy. So without a saved copy the ceiling an operator set would
// last until the next agent restart and then silently revert to
// DefaultMaxMemoryMB. That is not a rare event: the updater restarts the agent
// on every version it applies, and the verify endpoint took three versions in
// one day (1.4.48, 1.4.49, 1.4.50 on 2026-11-20). A limit that reverts on its
// own is the shape of defect orders 28-32 were about — the screen says 256MB,
// the endpoint enforces 150MB, and nothing says so.
//
// ★Where it goes is decided by internal/statedir, not by this package: the
// data directory is read-only on the shipped Linux units (section 31-5-3).
//
// ★This file stays for endpoints that already wrote it. The saved policy
// (config.PolicyModules) now carries the ceiling too, and the agent prefers
// that; this is the fallback for a box that updated from 1.4.51.

// memLimitFile is the file name inside the directory chosen by statedir.
const memLimitFile = "mem-limit"

// SaveMemLimitMB records an accepted ceiling so it survives a restart.
func SaveMemLimitMB(dataDir string, mb uint64) error {
	return statedir.Write(dataDir, memLimitFile, []byte(strconv.FormatUint(mb, 10)+"\n"))
}

// LoadMemLimitMB reads a previously accepted ceiling.
//
// ★The second return value distinguishes "nothing was ever set" from "0MB",
// because a bare 0 would read as "no ceiling at all" in overLimit. A file that
// is missing, empty, unparseable or below the floor reports false, and the
// caller keeps the built-in default — a corrupt file must not disable the
// ceiling, which is the same rule as "a failed read is unknown, not zero"
// (TestAFailedReadIsTreatedAsUnknownNotAsZero).
func LoadMemLimitMB(dataDir string) (uint64, bool) {
	b, ok := statedir.Read(dataDir, memLimitFile)
	if !ok {
		return 0, false
	}
	mb, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || mb < MinMemoryLimitMB {
		return 0, false
	}
	return mb, true
}
