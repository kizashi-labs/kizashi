package collector

import "strings"

// PipeNameTracker turns successive listings of the named-pipe namespace
// (\\.\pipe\*) into "newly appeared" pipe names for pipe_created events.
//
// **Why a listing and not ETW (P1-22, measured 2026-11-16 on ENDPOINT-01):**
// Microsoft-Windows-Kernel-File never reports NPFS. In one 40 s window an
// ordinary control file produced 26 events (IDs 10/11/12/26/30, paths decoded)
// while 6 pipes (server create, same-process connect, child-process connect)
// produced 0; 88,482 events over 15 min held no \Device\NamedPipe path at all.
// pipe_created had read zero for 8 months because the input never existed.
//
// A listing cannot name the creating process and misses a pipe that lives
// shorter than one poll interval. It does catch long-lived C2 pipes (an SMB
// beacon's \msagent_## lives as long as the beacon), which is what the shipped
// severity-9 rule selects on (PipeName only).
type PipeNameTracker struct {
	seen map[string]struct{}
}

// NewPipeNameTracker returns an empty tracker.
func NewPipeNameTracker() *PipeNameTracker {
	return &PipeNameTracker{seen: map[string]struct{}{}}
}

// Observe takes the current listing and returns the Sysmon-style names
// ("\" + name) that were absent from the previous listing, in listing order.
//
// The first call reports everything present. That is deliberate: a pipe that
// already exists when the agent starts (an implant that survived the restart)
// is exactly what the rule is for, and staying silent about it would hide it
// for as long as it lives.
//
// A name that disappears is forgotten, so re-creating it is reported again.
func (t *PipeNameTracker) Observe(names []string) []string {
	cur := make(map[string]struct{}, len(names))
	var fresh []string
	for _, n := range names {
		if n == "" {
			continue
		}
		p := SysmonPipeName(n)
		if _, dup := cur[p]; dup {
			continue
		}
		cur[p] = struct{}{}
		if _, ok := t.seen[p]; !ok {
			fresh = append(fresh, p)
		}
	}
	t.seen = cur
	return fresh
}

// SysmonPipeName normalises a pipe name to the Sysmon EID 17 form: a single
// leading backslash, e.g. "msagent_5x" -> "\msagent_5x". SigmaHQ pipe rules
// select on that form (`PipeName|contains: '\msagent_'`).
func SysmonPipeName(name string) string {
	return `\` + strings.TrimLeft(name, `\`)
}
