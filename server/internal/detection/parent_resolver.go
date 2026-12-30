// Package detection — parent_resolver.go resolves a process's parent image name
// from its PPID so that Sigma ParentImage rules can fire.
//
// The agent now resolves the parent on the endpoint (collector.ParentResolver)
// and ingestion writes parent_image / parent_name, so this is the fallback
// rather than the only source: it covers events from an older agent, and event
// shapes that carry no parent. When the event already names a parent, enrich
// leaves it alone — the endpoint saw the parent alive, which this cache cannot.
//
// It remains useful because it is the only option for a parent this server has
// seen but the agent could not name. It cannot replace the endpoint's answer: a
// parent that started before the correlation window is not in this cache, and
// the reconstruction never leaves this process's memory.
package detection

import (
	"context"
	"strconv"
	"sync"
	"time"
)

// parentResolverTTL bounds how long a pid→name mapping is retained.
const parentResolverTTL = 30 * time.Minute

type parentEntry struct {
	image string // full image path (or basename when only that is available)
	ts    time.Time
	// ancestry は端末が送ってきた祖先の系統（空白区切り）。ancestryAt は届いた時刻。
	ancestry   string
	ancestryAt time.Time
}

const (
	// ancestryTTL は、控えた系統を同じ pid の読み取りに付けてよい長さ。pid は使い回される
	// ので、image（parentResolverTTL）より短くする。
	ancestryTTL = 10 * time.Minute
	// ancestryWait は、読み取りの方が先に届いたときに起動のイベントを待つ上限。
	ancestryWait = 2 * time.Second
	// ancestryWaiters は同時に待てる数。評価の並行数（alertPipelineConcurrency）を待ちで
	// 埋めないための上限で、越えた分は待たずに評価する（＝鳴る側へ倒れる）。
	ancestryWaiters = 4
)

// parentResolver maintains a per-agent pid→name cache. All methods are
// safe for concurrent use.
type parentResolver struct {
	mu     sync.Mutex
	agents map[string]map[uint64]parentEntry
	ttl    time.Duration
	// waiters は waitForAncestry の同時数の上限。
	waiters chan struct{}
}

func newParentResolver() *parentResolver {
	return &parentResolver{
		agents: make(map[string]map[uint64]parentEntry),
		ttl:    parentResolverTTL,

		waiters: make(chan struct{}, ancestryWaiters),
	}
}

// enrich records this process event's pid→name and, when the event is a process
// event with a known parent, injects the resolved parent image name as
// "parent_process" (unless the event already carries a parent field). It is a
// no-op for non-process events and when the parent pid is not yet known.
//
// 機微なファイルの読み取り（FILE_ACTION_ACCESS）には、同じ pid の起動イベントが持っていた
// 祖先の系統を付ける。Linux の file イベントには comm しか無く、パッケージ更新の処理が
// 読んだのか、そうでないのかを見分ける材料が無いため。
func (r *parentResolver) enrich(event map[string]any) {
	// Cache the FULL image path (not the basename): SigmaHQ ParentImage rules match
	// path patterns (ParentImage|endswith '/nginx', ParentImage|startswith '/tmp/'),
	// which a bare basename cannot satisfy. Prefer the full-path fields and fall back
	// to the process name only when no path is available.
	image := firstNonEmpty(event, "Image", "image_path", "imagePath", "processName", "process_name")
	pid, okPid := eventUint(event, "pid")
	ppid, okPpid := eventUint(event, "ppid")
	agentID, _ := event["agent_id"].(string)

	r.mu.Lock()
	defer r.mu.Unlock()
	r.evict(agentID)

	if okPid && image != "" {
		cache := r.agents[agentID]
		if cache == nil {
			cache = make(map[uint64]parentEntry)
			r.agents[agentID] = cache
		}
		now := time.Now()
		entry := parentEntry{image: image, ts: now}
		if eventType, _ := event["type"].(string); eventType == "process" {
			// 系統の無い起動イベントなら空で上書きする。前の持ち主の系統を残さない。
			if a, _ := event["ancestry"].(string); a != "" {
				entry.ancestry, entry.ancestryAt = a, now
			}
		} else {
			entry.ancestry, entry.ancestryAt = cache[pid].ancestry, cache[pid].ancestryAt
		}
		cache[pid] = entry
	}
	if okPid && isFileRead(event) {
		if a, _ := event["ancestry"].(string); a == "" {
			if e := r.agents[agentID][pid]; e.ancestry != "" && time.Since(e.ancestryAt) < ancestryTTL {
				event["ancestry"] = e.ancestry
			}
		}
	}

	// Inject the parent image path only if the event does not already carry one.
	if !hasParent(event) && okPpid {
		if cache, ok := r.agents[agentID]; ok {
			if pe, ok := cache[ppid]; ok && pe.image != "" {
				event["parent_process"] = pe.image
			}
		}
	}
}

// isFileRead は機微なファイルの読み取りのイベントか。
func isFileRead(event map[string]any) bool {
	eventType, _ := event["type"].(string)
	op, _ := event["operation"].(string)
	return eventType == "file" && op == "FILE_ACTION_ACCESS"
}

// awaitsAncestry は、系統が分かるまで少し待つ値打ちのある読み取りか。
//
// 「Suspicious Read of /etc/shadow」が系統を見て外すのはこの 3 つの名前だけなので、
// ほかの読み取り（cat など）は待たせない。
func awaitsAncestry(event map[string]any) bool {
	if !isFileRead(event) {
		return false
	}
	if path, _ := event["path"].(string); path != "/etc/shadow" {
		return false
	}
	if user, _ := event["username"].(string); user != "root" {
		return false
	}
	switch name, _ := event["process_name"].(string); name {
	case "perl", "frontend", "adduser":
		a, _ := event["ancestry"].(string)
		return a == ""
	}
	return false
}

// waitForAncestry は、読み取りより後に処理される起動イベントを短く待つ。
//
// 2 つのイベントは 1 秒以内に続けて届き、AlertPipeline は並行に評価するので、順番は
// 保証されない。待っても来なければ、系統の無いまま評価する（＝鳴る）。
func (r *parentResolver) waitForAncestry(ctx context.Context, event map[string]any) {
	pid, ok := eventUint(event, "pid")
	if !ok || !awaitsAncestry(event) {
		return
	}
	agentID, _ := event["agent_id"].(string)
	known := func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		e := r.agents[agentID][pid]
		return e.ancestry != "" && time.Since(e.ancestryAt) < ancestryTTL
	}
	if known() {
		return
	}
	select {
	case r.waiters <- struct{}{}:
		defer func() { <-r.waiters }()
	default:
		return
	}
	deadline := time.NewTimer(ancestryWait)
	defer deadline.Stop()
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for !known() {
		select {
		case <-ctx.Done():
			return
		case <-deadline.C:
			return
		case <-tick.C:
		}
	}
}

// record caches a process's pid → full image path. Used by callers (the detection
// engine) that resolve and inject the parent field themselves rather than via enrich.
func (r *parentResolver) record(agentID string, pid uint64, imagePath string) {
	if pid == 0 || imagePath == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.evict(agentID)
	cache := r.agents[agentID]
	if cache == nil {
		cache = make(map[uint64]parentEntry)
		r.agents[agentID] = cache
	}
	cache[pid] = parentEntry{image: imagePath, ts: time.Now()}
}

// lookup returns the cached full image path for the given pid on this agent, or "".
func (r *parentResolver) lookup(agentID string, pid uint64) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if cache, ok := r.agents[agentID]; ok {
		if pe, ok := cache[pid]; ok {
			return pe.image
		}
	}
	return ""
}

func hasParent(event map[string]any) bool {
	// parent_image / parent_name come from the agent, which resolved the parent
	// on the endpoint while it was still alive. That answer is better than
	// anything this cache can reconstruct — it covers a parent that started
	// before the correlation window — so it must be recognised here, or the
	// resolver would inject its own guess alongside it.
	for _, k := range []string{
		"parent_image", "parent_name",
		"parent_process", "parentImagePath", "parent_image_path", "ParentImage",
	} {
		if s, _ := event[k].(string); s != "" {
			return true
		}
	}
	return false
}

// evict drops entries older than the TTL for the given agent.
func (r *parentResolver) evict(agentID string) {
	cache := r.agents[agentID]
	if cache == nil {
		return
	}
	cutoff := time.Now().Add(-r.ttl)
	for pid, e := range cache {
		if e.ts.Before(cutoff) {
			delete(cache, pid)
		}
	}
}

// firstNonEmpty returns the first non-empty string value among the given keys.
func firstNonEmpty(event map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := event[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

// eventUint coerces a pid/ppid field (which may arrive as float64 from JSON,
// or various int kinds, or a numeric string) to uint64.
func eventUint(event map[string]any, key string) (uint64, bool) {
	switch v := event[key].(type) {
	case float64:
		if v < 0 {
			return 0, false
		}
		return uint64(v), true
	case int:
		return uint64(v), true
	case int64:
		return uint64(v), true
	case uint32:
		return uint64(v), true
	case uint64:
		return v, true
	case string:
		if n, err := strconv.ParseUint(v, 10, 64); err == nil {
			return n, true
		}
	}
	return 0, false
}
