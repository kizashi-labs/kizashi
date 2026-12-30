//go:build windows

// Command etw-cost measures what the Microsoft-Windows-Kernel-File subscription
// in pipe_etw.go costs per delivered event, so that adding a keyword to its
// MatchAnyKeyword can be priced instead of guessed.
//
// Why this exists: section 14 of
// docs/results/live-20261008-windows-file-actor-shelf-overflow.md priced the
// VOLUME that FILENAME(0x10) would add (9,343 events/s on top of the agent's
// 8,008 events/s, in a window where neither mask hit a cap and neither lost an
// event) and then declined to add it, because the number that decides the
// question — what the delivery path costs per event — had never been measured.
// 14-7 lists that as the one missing figure. This harness produces it.
//
// It is a QA harness: not shipped to endpoints, not referenced by the agent.
//
// ── what it measures, and why it is not just the callback ───────────────────
//
// "The cost of handleETWEvent" is a misnomer, and the misnomer matters. The etw
// consumer calls decodeEvent (TdhGetEventInformation + TdhFormatProperty over
// EVERY property) on the OS callback thread BEFORE handleETWEvent is reached,
// unconditionally — see etw/consumer.go's eventRecordCallback. So an event the
// agent drops one line into handleETWEvent has already been fully decoded. The
// per-event cost is therefore dominated by the decode, which no keyword-side or
// callback-side filter can avoid: dropping EventID != 11 in the callback (14-5)
// saves the GetPropertyString and nothing else.
//
// This harness drives the SAME etw package the agent uses, with the SAME
// provider and level, and replicates handleETWEvent's branch (routing 26/27 to
// an op shelf keyed on FilePath, everything else to an actor shelf keyed on
// FileName, both filtered by the watched roots). What it reports:
//
//   - events delivered, broken down by EventID
//   - process CPU (user + kernel) over the window -> microseconds per event
//   - EventsLost / RealTimeBuffersLost from the session itself, so "the callback
//     could not keep up" is read off the session rather than inferred
//   - how many events reached each shelf and how many were dropped as
//     out-of-watched-root (the question in 14-7 item 3)
//
// ── it is a replica, and the replica is calibrated, not trusted ─────────────
//
// The callback here is a copy of handleETWEvent's shape, not the agent's own
// function (that lives in package windows, which pulls in the whole agent). So
// a number from this harness only means something next to the same number from
// the running agent: divide the agent's own CPU delta by its pipeETWDelivered
// delta over the same load and the two microsecond-per-event figures should
// agree. If they do not, this harness is measuring something else and its
// projection is void. Report both.
//
// ── usage ──────────────────────────────────────────────────────────────────
//
//	go build -o etw-cost.exe ./cmd/etw-cost
//
//	# arm A: the mask the agent takes today
//	etw-cost.exe -mask 0x1c80 -sec 60 -tag a
//	# arm B: the same mask plus FILENAME. ONE BIT different from A.
//	etw-cost.exe -mask 0x1c90 -sec 60 -tag b
//	# load generator (run as its own process; see -gen)
//	etw-cost.exe -gen -gendir C:\etwcost-churn -genworkers 6 -sec 70
//
// Must run elevated (ETW real-time sessions require it). Writes one JSON object
// to stdout; everything else goes to stderr.
//
// ── safety ─────────────────────────────────────────────────────────────────
//
// An ETW session that outlives its process stays registered with the OS and
// silently breaks the next start (this product has hit that). So: the session
// name is unique to this harness and this pid, orphaned sessions under the same
// prefix are swept BEFORE the window, teardown runs from a deferred block, and
// the registered sessions are re-queried afterwards and reported. The agent's
// own nine EDR-Agent-* sessions are never touched.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	etw "github.com/edr-platform/agent/internal/platform/windows/etw"
	"golang.org/x/sys/windows"
)

const (
	// kernelFileGUID / level are pipe_etw.go's, verbatim.
	kernelFileGUID = "{edd08927-9cc4-4e65-b970-c2560fb5c289}"
	enableLevel    = 0xFF

	// Event numbers. Written as the measured literals rather than as constants
	// imported from the agent: a constant that is wrong would make this harness
	// and the agent wrong in the same direction, and the whole point is to be
	// able to disagree with the agent.
	eventNameCreate = 10 // keyword FILENAME 0x10
	eventNameDelete = 11 // keyword FILENAME 0x10
	eventDeletePath = 26 // keyword DELETE_PATH 0x400
	eventRenamePath = 27 // keyword RENAME_SETLINK_PATH 0x800

	// Shelf sizes and TTL, as the agent has them (file_actor.go /
	// file_actor_ops.go). Copied so the replica's memory behaviour under load is
	// the agent's and not something gentler.
	actorMax   = 4096
	opMax      = 8192
	shelfTTL   = 5 * time.Second
	sessPrefix = "EDR-EtwCost-"
)

type shelfEntry struct {
	pid uint32
	at  time.Time
}

// counters is read only after the consumer has stopped and been waited on, so
// the plain fields need no synchronisation; delivered is atomic because the
// progress line reads it while the callback is running.
type counters struct {
	delivered atomic.Uint64

	byID map[uint16]uint64

	propHit, propMiss uint64

	opCandidates, opInRoot, opOutRoot, opEvicted uint64
	actorCandidates, actorInRoot, actorOutRoot   uint64
	actorEvicted                                 uint64

	dropped10 uint64

	dumpMatch string
	dumpMax   int
	dumpSeen  uint64

	cbNsTotal uint64
	cbNsMax   uint64

	opShelf    map[string]shelfEntry
	actorShelf map[string]shelfEntry
}

type result struct {
	Tag     string `json:"tag"`
	Host    string `json:"host"`
	UTC     string `json:"utc"`
	Mask    string `json:"mask"`
	MaskDec uint64 `json:"mask_dec"`
	Session string `json:"session"`
	Roots   string `json:"roots"`

	WallSec   float64           `json:"wall_sec"`
	Delivered uint64            `json:"delivered"`
	PerSec    float64           `json:"events_per_sec"`
	ByEventID map[string]uint64 `json:"by_event_id"`

	PropHit  uint64 `json:"prop_hit"`
	PropMiss uint64 `json:"prop_miss"`

	OpCandidates    uint64 `json:"op_candidates"`
	OpInRoot        uint64 `json:"op_in_root"`
	OpOutRoot       uint64 `json:"op_out_root"`
	OpEvicted       uint64 `json:"op_evicted"`
	OpShelfEnd      int    `json:"op_shelf_end"`
	ActorCandidates uint64 `json:"actor_candidates"`
	ActorInRoot     uint64 `json:"actor_in_root"`
	ActorOutRoot    uint64 `json:"actor_out_root"`
	ActorEvicted    uint64 `json:"actor_evicted"`
	ActorShelfEnd   int    `json:"actor_shelf_end"`
	DumpMatch       string `json:"dump_match,omitempty"`
	DumpSeen        uint64 `json:"dump_seen"`
	Route11         bool   `json:"route11"`
	Dropped10       uint64 `json:"dropped_event10"`

	CPUUserMs   float64 `json:"cpu_user_ms"`
	CPUKernelMs float64 `json:"cpu_kernel_ms"`
	CPUTotalMs  float64 `json:"cpu_total_ms"`
	CPUCores    int     `json:"cpu_logical_cores"`
	// Share of ONE logical core, not of the box. On a 2-vCPU endpoint 100 here
	// is half the machine; saying "percent CPU" without the denominator is how
	// a 2-core box gets read as if it were a 16-core one.
	CPUPctOneCore float64 `json:"cpu_pct_of_one_core"`
	UsPerEvent    float64 `json:"us_per_event"`
	CbUsPerEvent  float64 `json:"cb_us_per_event"`
	CbNsMax       uint64  `json:"cb_ns_max"`
	PeakWorkingMB float64 `json:"peak_working_set_mb"`

	EventsLost          uint32 `json:"events_lost"`
	RTBuffersLost       uint32 `json:"rt_buffers_lost"`
	LogBuffersLost      uint32 `json:"log_buffers_lost"`
	BuffersWritten      uint32 `json:"buffers_written"`
	NumberOfBuffers     uint32 `json:"number_of_buffers"`
	FreeBuffers         uint32 `json:"free_buffers"`
	QueryErr            string `json:"query_err,omitempty"`
	SweptBefore         int    `json:"swept_before"`
	LeftRegistered      string `json:"left_registered"`
	AgentSessionsBefore int    `json:"agent_sessions_before"`
	AgentSessionsAfter  int    `json:"agent_sessions_after"`
	Note                string `json:"note,omitempty"`
}

func main() {
	var (
		gen        = flag.Bool("gen", false, "run the load generator instead of a measurement window")
		maskStr    = flag.String("mask", "0x1c80", "MatchAnyKeyword (hex); 0x1c80 is pipe_etw.go's, 0x1c90 adds FILENAME")
		sec        = flag.Int("sec", 60, "window length in seconds")
		tag        = flag.String("tag", "", "label carried into the JSON (e.g. a / b)")
		rootsStr   = flag.String("roots", `C:\Windows\System32,C:\Windows\SysWOW64,C:\ProgramData,C:\Users,C:\Temp`, "watched roots (DOS), as WindowsFileCollector would set them")
		timeCb     = flag.Bool("timecb", true, "time each callback (two clock reads per event; set false to remove that overhead)")
		dumpMatch  = flag.String("dump", "", "print every event whose path contains this (case-insensitive) instead of only counting: id, pid, the path as ETW delivered it, and the lowercased form the shelf keys on")
		dumpMax    = flag.Int("dumpmax", 400, "stop printing after this many matches (the window still runs to its end)")
		route11    = flag.Bool("route11", false, "route NameDelete(11) to the op shelf and drop NameCreate(10), i.e. what order 7 would implement; without it, 10 and 11 fall through to the actor shelf exactly as today's handleETWEvent would")
		genDir     = flag.String("gendir", "", "generator: directory to churn in (created; must be OUTSIDE the watched roots for the out-of-root arm)")
		genWorkers = flag.Int("genworkers", 4, "generator: concurrent workers")
		genSettle  = flag.Int("gensettle", 0, "generator: seconds to wait before starting")
	)
	flag.Parse()

	if *gen {
		if err := runGenerator(*genDir, *genWorkers, *sec, *genSettle); err != nil {
			fmt.Fprintln(os.Stderr, "generator:", err)
			os.Exit(1)
		}
		return
	}

	mask, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(*maskStr), "0x"), 16, 64)
	if err != nil {
		fmt.Fprintln(os.Stderr, "bad -mask:", err)
		os.Exit(2)
	}
	if err := runWindow(mask, *maskStr, *sec, *tag, *rootsStr, *timeCb, *route11,
		*dumpMatch, *dumpMax); err != nil {
		fmt.Fprintln(os.Stderr, "window:", err)
		os.Exit(1)
	}
}

// ─── the measurement window ────────────────────────────────────────────────

func runWindow(mask uint64, maskStr string, sec int, tag, rootsStr string, timeCb, route11 bool,
	dumpMatch string, dumpMax int) error {
	host, _ := os.Hostname()
	roots, rootsErr := ntRoots(rootsStr)
	res := result{
		Tag: tag, Host: host, UTC: time.Now().UTC().Format(time.RFC3339),
		Mask: maskStr, MaskDec: mask, Roots: strings.Join(roots, ";"),
		CPUCores: numLogicalCores(), Route11: route11,
	}
	// The masks must be compared bit by bit, not by eye. Section 12-6 of the doc
	// records three days lost to reading 0x810 as if it contained DELETE_PATH.
	// So state the decomposition in the output of every run.
	res.Note = describeMask(mask)
	if rootsErr != nil {
		// Refuse the window rather than report in/out-of-root counts taken
		// against a root that matches nothing.
		return fmt.Errorf("watched roots could not be resolved: %w", rootsErr)
	}

	swept, sweepErr := sweepOrphans()
	res.SweptBefore = swept
	if sweepErr != nil {
		// Not fatal -- the window can still be taken -- but it belongs in the
		// result, because an unswept orphan from a killed run is exactly what
		// silently breaks the next start.
		res.Note = strings.TrimSpace(res.Note + " sweep:" + sweepErr.Error())
	}
	agentBefore, agentErr := countSessions("EDR-Agent-")
	res.AgentSessionsBefore = agentBefore
	if agentErr != nil {
		res.Note = strings.TrimSpace(res.Note + " agentSessionsBefore:" + agentErr.Error())
	}

	name := fmt.Sprintf("%s%d", sessPrefix, os.Getpid())
	res.Session = name

	prov, err := etw.ParseProvider(kernelFileGUID)
	if err != nil {
		return fmt.Errorf("resolve provider: %w", err)
	}
	prov.MatchAnyKeyword = mask
	prov.EnableLevel = enableLevel

	session := etw.NewRealTimeSession(name)
	if err := session.EnableProvider(prov); err != nil {
		_ = session.Stop()
		return fmt.Errorf("enable provider: %w", err)
	}
	// Teardown must happen on every path out of here, including a signal: a
	// session left registered is the failure mode this harness must not cause.
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		_ = session.Stop()
	}
	defer stop()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)
	defer signal.Stop(sigCh)

	c := &counters{
		byID:       map[uint16]uint64{},
		opShelf:    map[string]shelfEntry{},
		actorShelf: map[string]shelfEntry{},
		dumpMatch:  strings.ToLower(dumpMatch),
		dumpMax:    dumpMax,
	}
	consumer := etw.NewRealTimeConsumer(ctx).FromSessions(session)
	consumer.EventCallback = func(e *etw.Event) error {
		if !timeCb {
			c.handle(e, roots, route11)
			return nil
		}
		t0 := time.Now()
		c.handle(e, roots, route11)
		d := uint64(time.Since(t0))
		c.cbNsTotal += d
		if d > c.cbNsMax {
			c.cbNsMax = d
		}
		return nil
	}
	if err := consumer.Start(); err != nil {
		return fmt.Errorf("start consumer: %w", err)
	}

	cpu0, _ := processCPU()
	t0 := time.Now()
	deadline := time.After(time.Duration(sec) * time.Second)
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
wait:
	for {
		select {
		case <-deadline:
			break wait
		case <-sigCh:
			res.Note = strings.TrimSpace(res.Note + " interrupted")
			break wait
		case <-tick.C:
			fmt.Fprintf(os.Stderr, "  %4.0fs delivered=%d\n",
				time.Since(t0).Seconds(), c.delivered.Load())
		}
	}
	wall := time.Since(t0)
	cpu1, cpuErr := processCPU()

	// Query the session for lost events BEFORE stopping it: ControlTraceW(STOP)
	// returns the properties too, but a stopped session cannot be re-queried, so
	// doing it here keeps the failure of one from hiding the other.
	st, qErr := queryTraceStats(name)
	if qErr != nil {
		res.QueryErr = qErr.Error()
	} else {
		res.EventsLost = st.EventsLost
		res.RTBuffersLost = st.RealTimeBuffersLost
		res.LogBuffersLost = st.LogBuffersLost
		res.BuffersWritten = st.BuffersWritten
		res.NumberOfBuffers = st.NumberOfBuffers
		res.FreeBuffers = st.FreeBuffers
	}

	cancel()
	_ = consumer.Stop()
	consumer.Wait()
	stop()

	// After the consumer has been waited on, the callback thread is gone and the
	// plain counters are safe to read.
	res.WallSec = round(wall.Seconds(), 2)
	res.Delivered = c.delivered.Load()
	if wall > 0 {
		res.PerSec = round(float64(res.Delivered)/wall.Seconds(), 1)
	}
	res.ByEventID = map[string]uint64{}
	for id, n := range c.byID {
		res.ByEventID[strconv.Itoa(int(id))] = n
	}
	res.PropHit, res.PropMiss = c.propHit, c.propMiss
	res.OpCandidates, res.OpInRoot, res.OpOutRoot, res.OpEvicted =
		c.opCandidates, c.opInRoot, c.opOutRoot, c.opEvicted
	res.ActorCandidates, res.ActorInRoot, res.ActorOutRoot, res.ActorEvicted =
		c.actorCandidates, c.actorInRoot, c.actorOutRoot, c.actorEvicted
	res.OpShelfEnd, res.ActorShelfEnd = len(c.opShelf), len(c.actorShelf)
	res.Dropped10 = c.dropped10
	res.DumpMatch, res.DumpSeen = dumpMatch, c.dumpSeen

	if cpuErr == nil {
		user := float64(cpu1.user-cpu0.user) / 1e4 // 100ns units -> ms
		kern := float64(cpu1.kernel-cpu0.kernel) / 1e4
		res.CPUUserMs, res.CPUKernelMs = round(user, 1), round(kern, 1)
		res.CPUTotalMs = round(user+kern, 1)
		if wall > 0 {
			res.CPUPctOneCore = round((user+kern)/(wall.Seconds()*1000)*100, 2)
		}
		if res.Delivered > 0 {
			res.UsPerEvent = round((user+kern)*1000/float64(res.Delivered), 3)
		}
	} else {
		res.Note = strings.TrimSpace(res.Note + " cpu:" + cpuErr.Error())
	}
	if timeCb && res.Delivered > 0 {
		res.CbUsPerEvent = round(float64(c.cbNsTotal)/1000/float64(res.Delivered), 3)
		res.CbNsMax = c.cbNsMax
	}
	if mb, err := peakWorkingSetMB(); err == nil {
		res.PeakWorkingMB = round(mb, 1)
	}

	// Say out loud whether anything was left registered. Silence here would read
	// as "clean".
	left, leftErr := listSessions(sessPrefix)
	switch {
	case leftErr != nil:
		// NOT "clean". Nine windows in this measurement were read as clean;
		// that reading is only worth something if this branch can say otherwise.
		res.LeftRegistered = "UNKNOWN:" + leftErr.Error()
	case len(left) > 0:
		res.LeftRegistered = "LEFT:" + strings.Join(left, ",")
		for _, n := range left {
			_ = exec.Command("logman.exe", "stop", n, "-ets").Run()
			_ = exec.Command("logman.exe", "delete", n, "-ets").Run()
		}
	default:
		res.LeftRegistered = "clean"
	}
	agentAfter, agentAfterErr := countSessions("EDR-Agent-")
	res.AgentSessionsAfter = agentAfter
	if agentAfterErr != nil {
		res.Note = strings.TrimSpace(res.Note + " agentSessionsAfter:" + agentAfterErr.Error())
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(res)
}

// handle replicates ETWPipeCollector.handleETWEvent's branch. Kept in the same
// order as the original so the work per event is the same work: count first
// (before anything can drop the event), then route 26/27 by FilePath, then
// everything else by FileName.
func (c *counters) handle(e *etw.Event, roots []string, route11 bool) {
	c.delivered.Add(1)
	id := e.System.EventID
	c.byID[id]++

	// Before the branch, because the branch drops events: the whole point of
	// -dump is to see what an event carried, including the ones the agent would
	// throw away.
	if c.dumpMatch != "" {
		c.dump(e, id)
	}

	// What order 7 would do with the two FILENAME events: 11 carries the name
	// that disappeared, so it goes on the op shelf as a delete; 10 carries a
	// name that appeared and has no use here. Without -route11 both fall through
	// to the actor shelf below, which is what today's handleETWEvent would do if
	// the keyword were added and nothing else changed -- a side effect worth
	// being able to measure rather than reason about.
	if route11 {
		switch id {
		case eventNameDelete:
			c.opCandidates++
			p, ok := e.GetPropertyString("FileName")
			if !ok || p == "" {
				c.propMiss++
				return
			}
			c.propHit++
			c.record(c.opShelf, opMax, p, e.System.Execution.ProcessID, roots,
				&c.opInRoot, &c.opOutRoot, &c.opEvicted)
			return
		case eventNameCreate:
			c.dropped10++
			return
		}
	}

	if id == eventDeletePath || id == eventRenamePath {
		c.opCandidates++
		p, ok := e.GetPropertyString("FilePath")
		if !ok || p == "" {
			c.propMiss++
			return
		}
		c.propHit++
		c.record(c.opShelf, opMax, p, e.System.Execution.ProcessID, roots,
			&c.opInRoot, &c.opOutRoot, &c.opEvicted)
		return
	}

	c.actorCandidates++
	name, ok := e.GetPropertyString("FileName")
	if !ok || name == "" {
		c.propMiss++
		return
	}
	c.propHit++
	c.record(c.actorShelf, actorMax, name, e.System.Execution.ProcessID, roots,
		&c.actorInRoot, &c.actorOutRoot, &c.actorEvicted)
}

// record is recordFileActor / recordFileOp's body: lowercase the NT path, drop
// anything outside the watched roots, then insert with a TTL sweep and an
// oldest-first eviction when full.
func (c *counters) record(shelf map[string]shelfEntry, max int, ntPath string, pid uint32,
	roots []string, inRoot, outRoot, evicted *uint64) {
	if pid == 0 {
		return
	}
	key := strings.ToLower(ntPath)
	if !underRoot(key, roots) {
		*outRoot++
		return
	}
	*inRoot++
	now := time.Now()
	if len(shelf) >= max {
		for k, v := range shelf {
			if now.Sub(v.at) > shelfTTL {
				delete(shelf, k)
			}
		}
		if len(shelf) >= max {
			oldestKey, oldestAt, found := "", now, false
			for k, v := range shelf {
				if v.at.Before(oldestAt) {
					oldestKey, oldestAt, found = k, v.at, true
				}
			}
			if found {
				delete(shelf, oldestKey)
				*evicted++
			}
		}
	}
	shelf[key] = shelfEntry{pid: pid, at: now}
}

// dump prints one line per matching event. It reads the path the way handle
// does -- FilePath for 26/27, FileName for everything else -- because reading it
// the other way is exactly the mistake that leaves a shelf silently empty.
func (c *counters) dump(e *etw.Event, id uint16) {
	prop := "FileName"
	if id == eventDeletePath || id == eventRenamePath {
		prop = "FilePath"
	}
	raw, ok := e.GetPropertyString(prop)
	if !ok || raw == "" {
		return
	}
	lower := strings.ToLower(raw)
	if !strings.Contains(lower, c.dumpMatch) {
		return
	}
	c.dumpSeen++
	if c.dumpSeen > uint64(c.dumpMax) {
		return
	}
	// To stderr, so stdout stays one JSON object the caller can parse.
	fmt.Fprintf(os.Stderr, "DUMP\tid=%d\tpid=%d\tprop=%s\tutc=%s\traw=%s\tkey=%s\n",
		id, e.System.Execution.ProcessID, prop,
		e.System.TimeCreated.SystemTime.UTC().Format("15:04:05.000000"), raw, lower)
}

func underRoot(key string, roots []string) bool {
	if len(roots) == 0 {
		return true
	}
	for _, r := range roots {
		if strings.HasPrefix(key, r) {
			return true
		}
	}
	return false
}

// ─── load generator ────────────────────────────────────────────────────────

// runGenerator churns short-named files the way C:\Windows\WinSxS\Temp does
// during component-store servicing (the family section 14-4 named as the
// generator of both real bursts): create, then delete, over and over. Each
// cycle emits roughly one CreateNewFile(30) + NameCreate(10) + Create(12) +
// DeletePath(26) + NameDelete(11), i.e. about two FILENAME events.
//
// It runs as its OWN process on purpose. Generating load inside the measuring
// process would put the generator's CPU into the figure the measurement exists
// to produce.
func runGenerator(dir string, workers, sec, settle int) error {
	if dir == "" {
		return fmt.Errorf("-gendir is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if settle > 0 {
		time.Sleep(time.Duration(settle) * time.Second)
	}
	if workers < 1 {
		workers = 1
	}
	stop := time.Now().Add(time.Duration(sec) * time.Second)
	var ops, failed, deadWorkers atomic.Uint64
	var firstErr errOnce
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			sub := filepath.Join(dir, fmt.Sprintf("w%d", w))
			if err := os.MkdirAll(sub, 0o700); err != nil {
				// A worker that cannot make its directory produces NO load, and
				// the rate it was supposed to produce is the denominator of the
				// cost this harness reports. Swallowing this would report a
				// per-event cost measured at a load that never happened.
				deadWorkers.Add(1)
				firstErr.set(err)
				return
			}
			// Short leaf names, as the WinSxS\Temp family has (r / f / n /
			// Amd64): a long path would change the bytes per event and so the
			// bytes-per-second the session has to write.
			names := []string{"r", "f", "n", "a"}
			for time.Now().Before(stop) {
				for _, n := range names {
					p := filepath.Join(sub, n)
					fh, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
					if err != nil {
						// Counted, not ignored: a cycle that failed emitted no
						// FILENAME events, so a run with many of these generated
						// less than its cycle count suggests.
						failed.Add(1)
						firstErr.set(err)
						continue
					}
					_ = fh.Close()
					_ = os.Remove(p)
					ops.Add(1)
				}
			}
			_ = os.RemoveAll(sub)
		}(w)
	}
	wg.Wait()
	_ = os.RemoveAll(dir)
	total := ops.Load()
	out := map[string]any{
		"mode": "gen", "dir": dir, "workers": workers, "sec": sec,
		"create_delete_cycles": total,
		"cycles_per_sec":       round(float64(total)/float64(sec), 1),
		// Reported even when zero, so "the generator ran clean" is a value the
		// reader can see rather than an absence they have to assume.
		"failed_cycles": failed.Load(),
		"dead_workers":  deadWorkers.Load(),
		"first_error":   firstErr.string(),
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		return err
	}
	// Non-zero exit when any worker never started: the load that window saw is
	// not the load that was asked for, and the caller must be able to tell.
	if n := deadWorkers.Load(); n > 0 {
		return fmt.Errorf("%d/%d workers never started (first error: %s)",
			n, workers, firstErr.string())
	}
	return nil
}

// ─── session bookkeeping ───────────────────────────────────────────────────

// listSessions returns the registered sessions whose name starts with prefix,
// and whether logman could be asked at all.
//
// ★**"could not ask" must not look like "nothing is registered".** Both the
// orphan sweep and the leftover check read this, and an unreported logman
// failure would print "clean" for a box that still has a session registered --
// the failure mode this harness exists not to cause.
func listSessions(prefix string) ([]string, error) {
	out, err := exec.Command("logman.exe", "query", "-ets").Output()
	if err != nil && len(out) == 0 {
		return nil, fmt.Errorf("logman query -ets: %w", err)
	}
	var names []string
	for _, line := range strings.Split(string(out), "\n") {
		t := strings.TrimSpace(line)
		if !strings.HasPrefix(t, prefix) {
			continue
		}
		names = append(names, strings.Fields(t)[0])
	}
	return names, nil
}

// countSessions returns how many registered sessions start with prefix.
//
// ★**It returns the error rather than a sentinel.** A -1 in
// agent_sessions_before/after is a failure wearing a number's clothes: it reads
// as data, and the one thing the caller must not do is treat "could not ask"
// as a count. The caller has a place for a failure (the result's note).
func countSessions(prefix string) (int, error) {
	names, err := listSessions(prefix)
	if err != nil {
		return 0, err
	}
	return len(names), nil
}

// sweepOrphans stops and deletes every session this harness may have left
// registered. It runs BEFORE the window, so a run that was killed mid-window
// cannot poison the next one.
func sweepOrphans() (int, error) {
	names, err := listSessions(sessPrefix)
	if err != nil {
		return -1, err
	}
	for _, n := range names {
		_ = exec.Command("logman.exe", "stop", n, "-ets").Run()
		_ = exec.Command("logman.exe", "delete", n, "-ets").Run()
	}
	return len(names), nil
}

// describeMask names the keywords in a mask by AND-ing them out, so a run's own
// output can be checked against what was intended.
func describeMask(mask uint64) string {
	type kw struct {
		bit  uint64
		name string
	}
	known := []kw{
		{0x10, "FILENAME"}, {0x20, "FILEIO"}, {0x80, "CREATE"},
		{0x400, "DELETE_PATH"}, {0x800, "RENAME_SETLINK_PATH"},
		{0x1000, "CREATE_NEW_FILE"},
	}
	var on []string
	rest := mask
	for _, k := range known {
		if mask&k.bit != 0 {
			on = append(on, k.name)
			rest &^= k.bit
		}
	}
	s := "mask=" + strings.Join(on, "|")
	if rest != 0 {
		s += fmt.Sprintf("|unknown(0x%x)", rest)
	}
	return s
}

// ─── Win32: process times, peak working set, ControlTraceW(QUERY) ──────────

var (
	kernel32              = windows.NewLazySystemDLL("kernel32.dll")
	advapi32              = windows.NewLazySystemDLL("advapi32.dll")
	procGetProcessTimes   = kernel32.NewProc("GetProcessTimes")
	procControlTraceW     = advapi32.NewProc("ControlTraceW")
	procGetProcessMemInfo = windows.NewLazySystemDLL("psapi.dll").NewProc("GetProcessMemoryInfo")
)

type cpuTimes struct{ user, kernel int64 }

func processCPU() (cpuTimes, error) {
	var creation, exit, kernel, user windows.Filetime
	h := windows.CurrentProcess()
	r, _, e := procGetProcessTimes.Call(uintptr(h),
		uintptr(unsafe.Pointer(&creation)), uintptr(unsafe.Pointer(&exit)),
		uintptr(unsafe.Pointer(&kernel)), uintptr(unsafe.Pointer(&user)))
	if r == 0 {
		return cpuTimes{}, e
	}
	return cpuTimes{
		user:   int64(user.HighDateTime)<<32 | int64(user.LowDateTime),
		kernel: int64(kernel.HighDateTime)<<32 | int64(kernel.LowDateTime),
	}, nil
}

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

func peakWorkingSetMB() (float64, error) {
	h := windows.CurrentProcess()
	var pmc processMemoryCounters
	pmc.cb = uint32(unsafe.Sizeof(pmc))
	r, _, e := procGetProcessMemInfo.Call(uintptr(h), uintptr(unsafe.Pointer(&pmc)), uintptr(pmc.cb))
	if r == 0 {
		return 0, e
	}
	return float64(pmc.peakWorkingSetSize) / (1024 * 1024), nil
}

// wnodeHeader / eventTraceProperties mirror the Win32 layout. They are declared
// here rather than reused from the etw package because that package keeps them
// unexported and this harness must not change shipped code to measure it.
type wnodeHeader struct {
	BufferSize    uint32
	ProviderID    uint32
	HistoricalCtx uint64
	TimeStamp     int64
	Guid          windows.GUID
	ClientContext uint32
	Flags         uint32
}

type eventTraceProperties struct {
	Wnode               wnodeHeader
	BufferSize          uint32
	MinimumBuffers      uint32
	MaximumBuffers      uint32
	MaximumFileSize     uint32
	LogFileMode         uint32
	FlushTimer          uint32
	EnableFlags         uint32
	AgeLimit            int32
	NumberOfBuffers     uint32
	FreeBuffers         uint32
	EventsLost          uint32
	BuffersWritten      uint32
	LogBuffersLost      uint32
	RealTimeBuffersLost uint32
	LoggerThreadID      windows.Handle
	LogFileNameOffset   uint32
	LoggerNameOffset    uint32
}

// queryTraceStats reads the live session's own counters. EventsLost and
// RealTimeBuffersLost are the only place where "the consumer could not keep up"
// shows up as a number; `logman query -ets` does not print them for a real-time
// session (measured on ENDPOINT-01, 2026-11-06), so it cannot stand in for this.
func queryTraceStats(name string) (eventTraceProperties, error) {
	const (
		controlQuery        = 0
		wnodeFlagTracedGUID = 0x00020000
	)
	// ControlTraceW wants the properties struct followed by room for the logger
	// and log-file names in the same allocation.
	const bufSize = 1024
	buf := make([]byte, bufSize)
	props := (*eventTraceProperties)(unsafe.Pointer(&buf[0]))
	props.Wnode.BufferSize = bufSize
	props.Wnode.Flags = wnodeFlagTracedGUID
	props.LoggerNameOffset = uint32(unsafe.Sizeof(eventTraceProperties{}))
	props.LogFileNameOffset = props.LoggerNameOffset + 512

	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return eventTraceProperties{}, err
	}
	r, _, _ := procControlTraceW.Call(0, uintptr(unsafe.Pointer(namePtr)),
		uintptr(unsafe.Pointer(&buf[0])), controlQuery)
	if r != 0 {
		return eventTraceProperties{}, fmt.Errorf("ControlTraceW(QUERY,%s): %w", name, windows.Errno(r))
	}
	return *props, nil
}

// ─── misc ──────────────────────────────────────────────────────────────────

// ntRoots converts the DOS watched roots to the lowercase NT device prefixes the
// shelves are keyed on, the way setFileActorRoots does. A drive that cannot be
// resolved is kept as-is rather than dropped: a root silently missing would make
// everything under it look out-of-root, which is the exact conclusion this
// harness is asked to check.
func ntRoots(csv string) ([]string, error) {
	var out, bad []string
	for _, r := range strings.Split(csv, ",") {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		nt, err := dosToNT(r)
		if err != nil {
			bad = append(bad, fmt.Sprintf("%s(%v)", r, err))
		}
		out = append(out, strings.ToLower(nt))
	}
	sort.Strings(out)
	if len(bad) > 0 {
		return out, fmt.Errorf("roots left as DOS paths: %s", strings.Join(bad, " "))
	}
	return out, nil
}

// dosToNT converts a DOS root to the NT device path the shelves are keyed on.
//
// ★**An unresolvable drive is returned unchanged AND reported.** The shelves
// are keyed on NT paths, so a root left as "c:\users" matches nothing and
// everything under it looks out-of-watched-root -- which is the exact conclusion
// this harness is asked to check (14-7 item 3). Keeping the path and saying
// nothing would manufacture that answer.
func dosToNT(p string) (string, error) {
	if len(p) < 2 || p[1] != ':' {
		return p, nil
	}
	dev, err := queryDosDevice(p[:2])
	if err != nil {
		return p, err
	}
	return dev + p[2:], nil
}

func queryDosDevice(drive string) (string, error) {
	namePtr, err := windows.UTF16PtrFromString(drive)
	if err != nil {
		return "", err
	}
	buf := make([]uint16, 1024)
	n, err := windows.QueryDosDevice(namePtr, &buf[0], uint32(len(buf)))
	if err != nil {
		return "", err
	}
	if n == 0 {
		return "", fmt.Errorf("QueryDosDevice(%s): empty", drive)
	}
	return windows.UTF16ToString(buf[:n]), nil
}

func numLogicalCores() int {
	if n := os.Getenv("NUMBER_OF_PROCESSORS"); n != "" {
		if v, err := strconv.Atoi(n); err == nil {
			return v
		}
	}
	return 0
}

// errOnce keeps the first error any goroutine saw, so a run can report what
// went wrong and not only how often.
type errOnce struct {
	mu  sync.Mutex
	err error
}

func (e *errOnce) set(err error) {
	if err == nil {
		return
	}
	e.mu.Lock()
	if e.err == nil {
		e.err = err
	}
	e.mu.Unlock()
}

func (e *errOnce) string() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.err == nil {
		return ""
	}
	return e.err.Error()
}

func round(v float64, places int) float64 {
	p := 1.0
	for i := 0; i < places; i++ {
		p *= 10
	}
	return float64(int64(v*p+0.5*sign(v))) / p
}

func sign(v float64) float64 {
	if v < 0 {
		return -1
	}
	return 1
}
