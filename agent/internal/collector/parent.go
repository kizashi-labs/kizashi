package collector

import (
	"path/filepath"
	"sync"
)

// ParentResolver names the parent of an observed process.
//
// ppid on its own is not an answer. It is a number that the kernel reuses, and
// by the time anything downstream asks "what spawned this?" the parent has
// usually exited. Every consumer that wanted the parent invented its own way of
// getting it and none of them worked:
//
//   - The server read raw_data->>'parent_name' / ->>'parent_image'. The proto
//     carried neither, so the value was empty on every row ever written, and
//     mitreFromParentChild() — the Office-spawns-a-shell, browser-spawns-
//     PowerShell technique table — was called with an empty parent every time.
//     It could not match, ever.
//   - detection's parentResolver looks ppid up against recent events. That only
//     works while the parent is still inside the correlation window, and the
//     answer never leaves that process's memory.
//
// The endpoint is the one place where the question is cheap and the answer is
// right: the agent is notified of the create while the parent is still alive,
// and /proc — or QueryFullProcessImageName, or ps — is immediately to hand.
//
// Two sources, in order:
//
//  1. the cache — every process this agent has seen created, so a parent that
//     the agent watched start is named even after it exits;
//  2. an OS lookup — for parents that predate the agent, or that the agent
//     missed.
//
// Neither can name a parent that exited before the child was observed. That
// leaves the field empty, which is honest and uncommon, as against the previous
// behaviour of empty always.
type ParentResolver struct {
	mu    sync.RWMutex
	cache map[uint32]parentEntry
	// order records insertion order so the cache can be trimmed without
	// scanning. A long-lived agent on a busy host would otherwise accumulate one
	// entry per process created for the life of the process.
	order []uint32
	max   int
	// containerOf reads a process's containment. A field rather than a direct
	// call to containerContextOf so the join between "enrich a process event"
	// and "read /proc" can be tested: the parsing has its own tests and the call
	// site has its own, but with a direct call nothing covers the wire between
	// them, and deleting it passes every other test.
	containerOf func(pid uint32) ContainerContext
}

type parentEntry struct {
	name  string
	image string
	// ppid は祖先を辿るために要る。0 は「未取得」で、辿るときに OS へ
	// 訊いて埋める（pid 1 の親も 0 なので、余分に 1 回訊くだけで済む）。
	ppid uint32
	// chain は「この pid から上へ maxAncestry 件」を覚えたもの。同じ親から
	// 子が次々生まれるホストでは、これが無いと 1 件の process イベントごとに
	// 系統を辿り直す。プロセス生成は 1 日 100 万件規模なので、覚えるかどうかが
	// そのまま負荷になる。
	chain []string
}

// defaultParentCacheSize bounds the pid cache. Sized for a busy host's working
// set of live processes with room for recently-exited ones, which is what a
// parent lookup actually needs.
const defaultParentCacheSize = 4096

func NewParentResolver() *ParentResolver {
	return &ParentResolver{
		cache:       make(map[uint32]parentEntry, defaultParentCacheSize),
		max:         defaultParentCacheSize,
		containerOf: containerContextOf,
	}
}

// Observe records a process so it can later be named as somebody's parent, and
// records its own parent's pid so the chain above it can be walked.
// Called for every process-create the agent sees.
func (r *ParentResolver) Observe(pid, ppid uint32, name, image string) {
	if r == nil || pid == 0 || (name == "" && image == "") {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	if e, exists := r.cache[pid]; exists {
		// 既に居るなら ppid だけ補う。名前は最初に観測したものを残す
		// (後から OS に訊いた値より、生成時に見た値のほうが確か)。
		if e.ppid == 0 && ppid != 0 {
			e.ppid = ppid
			r.cache[pid] = e
		}
		return
	}
	{
		r.order = append(r.order, pid)
		// Trim oldest-first once over the bound.
		for len(r.order) > r.max {
			oldest := r.order[0]
			r.order = r.order[1:]
			delete(r.cache, oldest)
		}
	}
	r.cache[pid] = parentEntry{name: name, image: image, ppid: ppid}
}

// observeStart は、プロセスの生成を観測したときに pid の記録を**置き換える**。
// 既にある記録は、同じ pid を以前使っていた別のプロセスのもの。名前・実体・親・
// 覚えた系統をすべて新しいプロセスのものにする（Observe は名前を残すので使えない）。
func (r *ParentResolver) observeStart(pid, ppid uint32, name, image string) {
	if r == nil || pid == 0 || (name == "" && image == "") {
		return
	}
	r.mu.Lock()
	if _, exists := r.cache[pid]; exists {
		r.cache[pid] = parentEntry{name: name, image: image, ppid: ppid}
		r.mu.Unlock()
		return
	}
	r.mu.Unlock()
	r.Observe(pid, ppid, name, image)
}

// Resolve names the process with the given pid. Returns ("", "") when it cannot
// be determined — an empty parent is reported as empty, never guessed.
func (r *ParentResolver) Resolve(pid uint32) (name, image string) {
	if r == nil || pid == 0 {
		return "", ""
	}

	r.mu.RLock()
	e, ok := r.cache[pid]
	r.mu.RUnlock()
	if ok {
		return e.name, e.image
	}

	// Not seen by this agent: ask the OS. lookupProcess is per-platform
	// (parent_linux.go / parent_windows.go / parent_darwin.go).
	name, image = lookupProcess(pid)
	if name == "" && image == "" {
		return "", ""
	}
	if name == "" && image != "" {
		name = filepath.Base(image)
	}
	// Cache it: a parent asked about once is usually asked about again, and the
	// OS lookup is the expensive path.
	r.Observe(pid, 0, name, image)
	return name, image
}

// maxAncestry bounds how far up the chain is recorded.
//
// 8 で足りる根拠は実測: 誤検知の元になっていた AWS SSM Patch Manager の
// 系統は curl から数えて 4 段（sh → python3 → _script.sh → sh →
// ssm-document-wo）。上限を大きくしても、systemd までの残りは
// 区別の役に立たないうえ、イベント 1 件あたりの文字数がそのまま増える。
const maxAncestry = 8

// Ancestry は pid から上へ、名前を引ける範囲の系統を返す。先頭が pid 自身
// （呼び出し側は親の pid を渡すので、先頭は親になる）。
//
// **深さ 1 の親だけでは区別できない誤検知があるために要る。** 実測した例:
//
//	ssm-document-wo → sh -c .../PatchLinux/_script.sh
//	  → python3 -u ./main_entrance_cross_account.py
//	    → sh -c curl .../latest/meta-data/iam/security-credentials
//
// curl の親は sh、その親が python3 で、**SSM が見えるのは 3 段上**。
// ParentImage しか無い状態では、これと攻撃者の curl を区別する材料が
// どこにも無かった。
//
// 名前を引けなければそこで止める（推測しない）。pid 1 は含めない ——
// どの系統も最後は init/systemd に行き着くので、区別の役に立たない。
func (r *ParentResolver) Ancestry(pid uint32) []string {
	if r == nil || pid <= 1 {
		return nil
	}
	if cached := r.cachedChain(pid); cached != nil {
		return cached
	}

	var (
		out  []string
		seen = make(map[uint32]bool, maxAncestry)
	)
	for cur := pid; cur > 1 && len(out) < maxAncestry; {
		// pid の使い回しや、壊れた ppid による輪を踏まない。
		if seen[cur] {
			break
		}
		seen[cur] = true

		name, image := r.Resolve(cur)
		entry := image
		if entry == "" {
			entry = name
		}
		if entry == "" {
			break
		}
		out = append(out, entry)
		cur = r.parentPID(cur)
	}
	if len(out) > 0 {
		r.rememberChain(pid, out)
	}
	return out
}

// cachedChain は覚えてある系統を返す。無ければ nil。
func (r *ParentResolver) cachedChain(pid uint32) []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if e, ok := r.cache[pid]; ok && len(e.chain) > 0 {
		return e.chain
	}
	return nil
}

func (r *ParentResolver) rememberChain(pid uint32, chain []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e, ok := r.cache[pid]; ok {
		e.chain = chain
		r.cache[pid] = e
	}
}

// parentPID は pid の親を返す。キャッシュに無ければ OS に訊き、覚える。
// 0 は「これ以上辿れない」。
func (r *ParentResolver) parentPID(pid uint32) uint32 {
	r.mu.RLock()
	e, ok := r.cache[pid]
	r.mu.RUnlock()
	if ok && e.ppid != 0 {
		return e.ppid
	}

	// lookupParentPID は OS ごと (parent_linux.go / parent_windows.go /
	// parent_darwin.go)。読めなければ 0 を返す。
	ppid := lookupParentPID(pid)
	if ppid == 0 {
		return 0
	}
	r.mu.Lock()
	if e, ok := r.cache[pid]; ok {
		e.ppid = ppid
		r.cache[pid] = e
	}
	r.mu.Unlock()
	return ppid
}

// Fill records evt's own identity and populates its parent fields. It is the
// single place a process event acquires a parent, so every platform collector
// gets the same behaviour without repeating it twelve times.
func (r *ParentResolver) Fill(evt *ProcessEvent) {
	if r == nil || evt == nil {
		return
	}
	// Record first: a process that spawns a child immediately is then already
	// nameable when that child arrives.
	//
	// **生成（と exec）のイベントは、その pid の記録を置き換える。** Observe は
	// 「最初に見た名前を残す」ので、pid が使い回されると、新しいプロセスの子が
	// 終了済みの古いプロセスを親と名乗る。実測 (2026-10-28、WIN-ENDPOINT-01):
	// 9 秒前に ssm-document-worker が pid 5636 で起動したのに、その子の PowerShell
	// 12 件の親が、同じ pid を以前使っていた WmiPrvSE.exe と記録され、WMI 系の
	// 規則（重大度 8）を鳴らしていた。終了イベントは同じプロセスの話なので置き換えない。
	if evt.Action == "terminate" {
		r.Observe(evt.PID, evt.PPID, evt.ProcessName, evt.ImagePath)
	} else {
		r.observeStart(evt.PID, evt.PPID, evt.ProcessName, evt.ImagePath)
	}

	if evt.ParentName != "" || evt.ParentImage != "" {
		// A collector that already knows the parent is left alone. None does
		// today — the macOS ESF callback passes ppid only — but a sensor that
		// gets the parent from the kernel alongside the child should not have
		// it overwritten by a lookup that can only be less accurate.
		return
	}
	evt.ParentName, evt.ParentImage = r.Resolve(evt.PPID)
	if len(evt.AncestorImages) == 0 {
		evt.AncestorImages = r.Ancestry(evt.PPID)
	}
}

// EnrichProcess fills everything the endpoint can determine about a process
// event that the collectors do not already know: its parent, and its
// containment. One call site rather than twelve, so a new sensor gets both
// without having to remember either.
// EnrichNetwork は接続したプロセスの実体のパスを埋める。ProcessName が空なら
// （Windows の ETW 経路は PID しか持たない）名前も埋める。
//
// ★実測（2026-10-23）: SSM エージェントの定期通信が C2 ビーコンとして毎日 30 件
// 以上鳴っていたが、Linux の process_name は 16 バイトの comm（`ssm-agent-worke`、
// だれでも名乗れる）、WIN-ENDPOINT-01（ETW 経路）は空で、プロセスで除外する
// 根拠が無かった。pid の使い回しは、プロセス生成イベントが observeStart で置き換える（Fill）。
func (r *ParentResolver) EnrichNetwork(evt *NetworkEvent) {
	if r == nil || evt == nil || evt.PID == 0 || evt.ImagePath != "" {
		return
	}
	name, image := r.Resolve(evt.PID)
	evt.ImagePath = image
	if evt.ProcessName == "" {
		evt.ProcessName = name
	}
}

func (r *ParentResolver) EnrichProcess(evt *ProcessEvent) {
	if evt == nil {
		return
	}
	r.Fill(evt)
	if evt.Container.ID == "" && r.containerOf != nil {
		evt.Container = r.containerOf(evt.PID)
	}
}
