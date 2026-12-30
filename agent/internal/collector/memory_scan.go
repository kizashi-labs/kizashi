// memory_scan.go holds the OS-agnostic parts of the M1 memory/injection scanner
// (the per-OS region enumeration lives in memory_scan_{linux,windows}.go). See
// docs/design/メモリ・インジェクション検知設計.md.
package collector

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"strings"
	"time"

	"github.com/edr-platform/agent/internal/telemetry"
	v1 "github.com/edr-platform/proto/agent/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// MemoryFinding describes a suspicious memory region in a process — an
// injection/shellcode indicator (RWX or unbacked-executable).
type MemoryFinding struct {
	PID         int    `json:"pid"`
	ProcessName string `json:"process_name"`
	Address     string `json:"address"` // "<start>-<end>" hex
	Perms       string `json:"perms"`   // "rwxp" (linux) or "RWX"/"EXEC" (windows)
	Size        uint64 `json:"size"`
	Unbacked    bool   `json:"unbacked"`     // executable but not file/image-backed
	RWX         bool   `json:"rwx"`          // writable + executable
	YARAMatched bool   `json:"yara_matched"` // curated in-memory YARA rule hit
	// Entropy is the Shannon entropy (0-8 bits/byte) of the region's leading
	// bytes — a content measure that corroborates a suspicion the enumeration
	// could only make from metadata. 0 means "not measured": the region was
	// never content-scanned (not RWX, guarded, or unreadable). **0 is not
	// "low entropy"**, and nothing downstream may read it as such.
	Entropy float64 `json:"entropy"`
	Reason  string  `json:"reason"`
	// Module names the file behind a file-backed region (an image or mapping):
	// the lower-cased base name ("clr.dll"), the path as the OS reports it, and,
	// on Windows, the region's offset from the image base. Empty for unbacked
	// regions and when the OS would not say. The server tells a runtime's own
	// writable code (.NET Framework's clr.dll makes a page of itself RWX) from a
	// patched security DLL (amsi.dll, ntdll.dll) by this — without it both are
	// the same anonymous "RWX, file-backed" shape.
	Module       string `json:"module,omitempty"`
	ModulePath   string `json:"module_path,omitempty"`
	ModuleOffset string `json:"module_offset,omitempty"` // "0x3000"

	// jitShaped marks a region that has the V8 JIT's own shape: a private
	// anonymous RWX mapping ("rwxp", no pathname) in a process whose
	// executable — read from /proc/<pid>/exe, which the process cannot rename —
	// is the node runtime. It is not sent; shouldEmitMemoryFinding drops it
	// unless the content scan matched (see isJITRuntimeImage).
	jitShaped bool
}

// maxRegionScanBytes caps how much of a suspicious memory region is read and
// YARA-scanned (4 MiB) — enough to catch an implant header/body without reading
// gigabyte-sized heaps. Shared by every OS scanner so the read cost per region is
// bounded identically everywhere.
const maxRegionScanBytes = 4 << 20

// shouldContentScan reports whether a region's bytes should be read and passed to
// the in-memory YARA matcher.
//
// Only RWX (writable+executable) regions are content-scanned: they are the
// classic injected-shellcode shape, and unbacked read-execute pages are common
// enough in ordinary processes that reading all of them would multiply the scan
// cost for little signal.
//
// guarded excludes PAGE_GUARD regions (Windows). Reading a guard page is not a
// neutral observation — the guard exists so the owning process gets notified on
// access, and stack-growth guards in particular are load-bearing. Enumeration
// still reports the region; only the content read is skipped.
func shouldContentScan(rwx, guarded bool) bool {
	return rwx && !guarded
}

const (
	// entropySampleSize is how many leading bytes of an already-read region are
	// measured. The region read is capped at maxRegionScanBytes (4 MiB) for YARA;
	// entropy converges long before that, so measuring the whole buffer would cost
	// 64x the work for the same number.
	entropySampleSize = 64 << 10
	// highEntropyThreshold is where a region's bytes stop looking like code and
	// start looking like ciphertext or compressed data — the shape of packed
	// shellcode. x86 code sits around 6.0-6.5; encrypted payloads approach 8.0.
	highEntropyThreshold = 7.0
)

// shannonEntropy returns the Shannon entropy of b in bits per byte (0-8).
// Uniform-random bytes approach 8.0; a single repeated byte is 0. Empty input
// is 0 — the caller must not treat that as a measurement.
func shannonEntropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var counts [256]int
	for _, c := range b {
		counts[c]++
	}
	n := float64(len(b))
	var h float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

// annotateEntropy measures data (the bytes already read for the YARA pass, so
// this costs no extra I/O) and records the result on f.
//
// Enumeration can only say "this region's *metadata* looks odd" — RWX, or
// executable with no file behind it. Both shapes occur in healthy processes,
// which is why the size floors in shouldEmitMemoryFinding exist at all. Entropy
// is the first thing here that looks at what the region actually *contains*, so
// it is what separates "unusual allocation" from "there is packed code in it".
//
// It only annotates; it never promotes a finding on its own. A region that
// would be dropped by the size floor is still dropped — high entropy in a
// 4 KiB RWX page is what a JIT'd constant pool looks like too.
func annotateEntropy(f *MemoryFinding, data []byte) {
	if len(data) == 0 {
		return
	}
	sample := data
	if len(sample) > entropySampleSize {
		sample = sample[:entropySampleSize]
	}
	f.Entropy = shannonEntropy(sample)
	if f.Entropy >= highEntropyThreshold {
		f.Reason += fmt.Sprintf("／高エントロピー%.2f（暗号化・圧縮シェルコードの裏取り）", f.Entropy)
	}
}

// MemoryScanStats reports what one scan cycle actually cost. It exists because
// the default-ON decision (#511) had to be made on measured overhead rather than
// estimates, and it stays because the same numbers are what diagnose a host whose
// scans turn out expensive — a fleet is not uniform, and process count and
// address-space size vary by orders of magnitude across roles.
//
// The counters distinguish work that was *attempted* from work that was
// *skipped*, because the two dominate on different hosts: on Windows most system
// processes cannot be opened without SeDebugPrivilege (SkippedUnreadable), while
// on a JIT-heavy host the allowlist does the culling (SkippedAllowlisted).
type MemoryScanStats struct {
	ProcessesEnumerated int // PIDs seen (/proc entries, Toolhelp snapshot)
	ProcessesScanned    int // PIDs whose regions were actually walked
	SkippedAllowlisted  int // JIT/managed-runtime allowlist hits

	// SkippedUnreadable — **開こうとして断られた** PID の数。
	//
	// 以前はここに「終了したプロセス」も混ざっていました。両方を
	// 1つの数に入れると、**この数は使えません** —— プロセスは走査中に
	// 普通に終了するので、健全な端末でも毎周期ゼロになりません。
	// 混ざったままでは「見えていない端末」を判定できず、実際どこも
	// 判定していませんでした。
	SkippedUnreadable int

	// SkippedGone — 走査するまでに終了していた PID の数。
	// **正常です。** 見えていないことではありません。
	SkippedGone int

	// SkippedProtected — 断られたが OS の保護プロセス（PPL）だった PID の数
	// （Windows のみ）。**数えはするが、failed にはしない。**
	//
	// 実測（2026-11-16、ENDPOINT-01 に SYSTEM で問い合わせ）: 開けなかった 12 件は
	// **12 件すべて保護プロセス**だった —— csrss×3・smss・services・wininit
	// (0x61)、System・Registry (0x72)、SecurityHealthService・svchost 1 本
	// (0x51)、MsMpEng・MpDefenderCoreService (0x31)。これを SkippedUnreadable に
	// 入れていたので、**Windows の端末は全台が恒常的に telemetry_mode=failed**
	// だった。
	SkippedProtected   int
	RegionsExamined    int // memory regions inspected across all processes
	RegionsYARAScanned int // regions whose bytes were read and YARA-scanned
	BytesYARAScanned   int64
	RawFindings        int // suspicious regions before the size-floor policy
	EmittedFindings    int // regions actually reported as events
	Duration           time.Duration

	// Slowest single process in the cycle — identifies the one address space
	// (huge heap, thousands of regions) that dominates the cycle cost, which the
	// totals alone cannot show.
	SlowestPID      int
	SlowestProcess  string
	SlowestDuration time.Duration
}

// observeProcess records one process's contribution to the cycle, keeping the
// slowest one seen. Called by each per-OS scanner.
func (s *MemoryScanStats) observeProcess(pid int, name string, regions int, d time.Duration) {
	s.ProcessesScanned++
	s.RegionsExamined += regions
	if d > s.SlowestDuration {
		s.SlowestPID, s.SlowestProcess, s.SlowestDuration = pid, name, d
	}
}

// memScanSensor は telemetry に登録する名前です。
const memScanSensor = "memscan"

// report — 走査できなかったことを、端末の外に出します。
//
// **この数値はこれまで端末の中だけにありました。** 出ていたのは
// `slog.Debug` の1行で、既定のログ水準では出ません。読む人もいません。
//
// 何が見えなくなるか: このスキャナは RWX / 非バック実行領域 ——
// **コード注入とシェルコード**を探します。開けなかったプロセスの中は
// 見ていません。サーバから見ると、注入されていない端末と、
// 中を見られなかった端末が**同じ姿**です。
//
// これが効くのは Windows です。MemoryScanStats のコメントが言うとおり、
// **SeDebugPrivilege が無いとシステムプロセスはほぼ開けません。**
//
// 数えるのは「断られた」ものだけです。**終了していたプロセスは
// 数えません** —— 走査中に終了するのは正常で、混ぜると健全な端末まで
// 毎周期赤くなり、本当に見えていない端末がその中に埋もれます。
// （FIM で「存在しないパス」を数えなかったのと同じ判断です。）
func (s MemoryScanStats) report() {
	switch {
	case s.ProcessesEnumerated == 0:
		telemetry.Set(memScanSensor, telemetry.ModeFailed,
			"プロセスを1件も列挙できませんでした")
	case s.SkippedUnreadable > 0:
		// ★**文言を変えた（2026-11-16）。** 旧版は保護プロセスまで数えて
		// 「開けなかったプロセス N 件 / 列挙 M 件」と送っていた。サーバの
		// 劣化アラートはその旧い文言を「保護プロセス込みの数」として
		// 読み飛ばすので、**この文言を旧い形に戻さないこと**
		// （server/internal/scheduler/agent_health_alerter.go）。
		telemetry.Set(memScanSensor, telemetry.ModeFailed,
			fmt.Sprintf("保護されていないのに開けなかったプロセス %d 件 / 列挙 %d 件",
				s.SkippedUnreadable, s.ProcessesEnumerated))
	default:
		// 直ったら赤も消します。**直らない赤は、赤でないのと同じです。**
		telemetry.Forget(memScanSensor)
	}
}

// LogArgs renders the stats as slog key/value pairs for the per-cycle load line.
func (s MemoryScanStats) LogArgs() []any {
	return []any{
		"duration_ms", s.Duration.Milliseconds(),
		"procs_enumerated", s.ProcessesEnumerated,
		"procs_scanned", s.ProcessesScanned,
		"skipped_allowlisted", s.SkippedAllowlisted,
		"skipped_unreadable", s.SkippedUnreadable,
		"skipped_gone", s.SkippedGone,
		"skipped_protected", s.SkippedProtected,
		"regions_examined", s.RegionsExamined,
		"regions_yara_scanned", s.RegionsYARAScanned,
		"yara_bytes", s.BytesYARAScanned,
		"findings_raw", s.RawFindings,
		"findings_emitted", s.EmittedFindings,
		"slowest_pid", s.SlowestPID,
		"slowest_process", s.SlowestProcess,
		"slowest_ms", s.SlowestDuration.Milliseconds(),
	}
}

// Alerting size floors. Enumeration finds every RWX / unbacked-executable region,
// but reporting all of them floods false positives on healthy hosts: libffi
// closures and JIT trampolines are a single page, and anonymous executable
// mappings (dlopen thunks, GObject/ffi closures) are common and small. Genuine
// injected code — shellcode, Cobalt Strike beacons, reflective DLL bodies — is
// larger, and the distinctive ones carry a curated in-memory YARA signature.
const (
	// minRWXAlertBytes: an RWX region below this (a single page) with no YARA
	// match is treated as a benign trampoline/closure (e.g. libffi) and dropped.
	minRWXAlertBytes = 8 << 10 // 8 KiB
	// minUnbackedAlertBytes: a bare unbacked read-execute region (no write, no
	// YARA match) below this is the noisiest, lowest-signal class — dropped —
	// while large anonymous executable payloads are still surfaced.
	minUnbackedAlertBytes = 256 << 10 // 256 KiB
)

// shouldEmitMemoryFinding decides whether an enumerated region is reported as an
// alert. A curated in-memory YARA match (content confirmation) always wins;
// otherwise size gates cut the benign trampoline/closure/anon-exec classes that
// exist in ordinary healthy processes. Shared by every OS scanner.
func shouldEmitMemoryFinding(f MemoryFinding) bool {
	if f.YARAMatched {
		return true
	}
	// The V8 JIT's code space, in a process whose executable is node but whose
	// name is not (see isJITRuntimeImage). Dropped only here, after the
	// content scan: a curated YARA hit in the same region still reports above.
	if f.jitShaped {
		return false
	}
	if f.RWX {
		return f.Size >= minRWXAlertBytes
	}
	// unbacked non-RWX (read-execute)
	return f.Size >= minUnbackedAlertBytes
}

// memoryScanAllowlist holds process names that legitimately allocate RWX /
// unbacked-executable memory (JIT compilers / managed runtimes), to limit false
// positives. Holds both Linux /proc/comm names and lowercased Windows image
// names so both scanners can share it.
//
// On Linux a comm match is not enough on its own: the comm is self-reported,
// so the executable must also be one of memoryScanAllowlistImages. On Windows
// the name is the image file name from the process snapshot, which the
// process cannot rename after creation.
var memoryScanAllowlist = map[string]bool{
	"chrome": true, "chromium": true, "firefox": true, "msedge": true,
	"node": true, "java": true, "mono": true, "wine": true, "wineserver": true,
	"dotnet": true, "code": true, "discord": true, "slack": true,
	// Node/V8 renames its process via /proc/comm — Next.js runs as "next-server",
	// not "node", so the V8 JIT's RWX code space tripped the scanner on every
	// host running the frontend. Same runtime class as "node" above.
	"next-server": true,
	// Windows image names (lowercased)
	"chrome.exe": true, "msedge.exe": true, "firefox.exe": true, "node.exe": true,
	"java.exe": true, "dotnet.exe": true, "code.exe": true, "powershell_ise.exe": true,
}

// isMemoryScanAllowlisted reports whether a process name belongs to a known
// RWX / exec-anonymous-allocating runtime (JIT / managed runtime).
//
// It also matches the first whitespace-separated token: Linux /proc/comm caps a
// process title at 15 bytes, so Next.js's "next-server (v15.1.0)" arrives as
// "next-server (v" — the space-split base ("next-server") is what must match.
func isMemoryScanAllowlisted(name string) bool {
	if memoryScanAllowlist[name] {
		return true
	}
	if i := strings.IndexByte(name, ' '); i > 0 {
		return memoryScanAllowlist[name[:i]]
	}
	return false
}

// memoryScanAllowlistImages are the executable base names (from
// /proc/<pid>/exe) of the runtimes memoryScanAllowlist names on Linux. The
// Linux scanner skips a process only when its comm is on memoryScanAllowlist
// AND its executable is one of these (see isMemoryScanAllowlistedImage).
//
// The base name differs from the comm for some of them: mono runs as
// mono-sgen, Firefox ships firefox-bin next to the firefox wrapper, Discord's
// binary is capitalised, a distro chromium may be chromium-browser, and
// Next.js's "next-server" is node. Measured on the verification EC2
// (2026-12-18): the only allowlisted processes there were "node" and
// "next-server (v", both /usr/local/bin/node. The others are the runtimes'
// install layouts, not measured on an endpoint.
var memoryScanAllowlistImages = map[string]bool{
	"chrome": true, "chromium": true, "chromium-browser": true,
	"firefox": true, "firefox-bin": true, "msedge": true,
	"node": true, "nodejs": true, "java": true, "mono": true, "mono-sgen": true,
	"wine": true, "wine64": true, "wineserver": true, "dotnet": true,
	"code": true, "discord": true, "Discord": true, "slack": true,
}

// isMemoryScanAllowlistedImage reports whether exe — the target of
// /proc/<pid>/exe — is one of the allowlisted runtimes.
//
// Why the executable: the comm that isMemoryScanAllowlisted reads is
// self-reported. Any process can call prctl(PR_SET_NAME, "node") or write
// /proc/self/comm, and before this check that alone exempted it from the whole
// memory scan — RWX and unbacked regions and the YARA content scan. The kernel
// sets exe at execve and the process cannot change it afterwards.
//
// The path must be absolute and outside the world-writable directories, and
// not a memfd, so dropping /tmp/node or exec'ing a memfd named node does not
// buy the exemption. Unlike isJITRuntimeImage, a "(deleted)" executable is
// accepted: a package upgrade (openjdk, Chrome's .deb) unlinks the binary
// under every running JVM or browser, and refusing it would bring their JIT
// regions back as findings until restart. Deleting the file gains an attacker
// nothing they would not get by leaving it in place. A binary named like a
// runtime elsewhere still passes: that is the residual gap, the same one
// isJITRuntimeImage has.
func isMemoryScanAllowlistedImage(exe string) bool {
	exe = strings.TrimSuffix(exe, " (deleted)")
	if !strings.HasPrefix(exe, "/") || strings.HasPrefix(exe, "/memfd:") {
		return false
	}
	for _, d := range worldWritableDirs {
		if strings.HasPrefix(exe, d) {
			return false
		}
	}
	i := strings.LastIndexByte(exe, '/')
	return memoryScanAllowlistImages[exe[i+1:]]
}

// jitRuntimeImages are executable base names (from /proc/<pid>/exe) of runtimes
// whose JIT keeps its code space in private anonymous RWX memory. Only node is
// here, because only node was measured to need it — see isJITRuntimeImage.
var jitRuntimeImages = map[string]bool{"node": true, "nodejs": true}

// worldWritableDirs are directories any local user can drop a file into. An
// executable there that merely calls itself "node" is not the runtime.
var worldWritableDirs = []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/"}

// isJITRuntimeImage reports whether exe — the target of /proc/<pid>/exe — is the
// node runtime, for the purpose of telling V8's JIT code space from injected
// code.
//
// Why the executable and not the name: node renames itself. /proc/<pid>/comm,
// which isMemoryScanAllowlisted reads, is whatever the program last set with
// process.title / prctl(PR_SET_NAME), truncated to 15 bytes. Measured on the
// verification EC2 (2026-11-19〜12-18, all /usr/local/bin/node in docker
// builds of the frontend): "npm install", "npm install @ne", "npm install esl",
// "npm run build", "next-build (v16" and "MainThread" (tsc's type-check
// process) — 936 RWX findings and 296 sev-7 alerts, all the same two
// regions, every one private anonymous "rwxp": 0x3b000 bytes (241,664) and
// about 509 MiB (534,249,472 / 534,511,616, V8's code range), zero YARA hits.
// The kernel sets exe at execve; the process cannot change it afterwards.
//
// The path must be absolute, still present (not "(deleted)") and outside the
// world-writable directories, so dropping /tmp/node does not buy the
// exemption. A binary elsewhere named node still would: that is the residual
// gap, narrower than the comm-based allowlist, which any process can join by
// renaming itself.
func isJITRuntimeImage(exe string) bool {
	if !strings.HasPrefix(exe, "/") || strings.HasSuffix(exe, " (deleted)") {
		return false
	}
	for _, d := range worldWritableDirs {
		if strings.HasPrefix(exe, d) {
			return false
		}
	}
	i := strings.LastIndexByte(exe, '/')
	return jitRuntimeImages[exe[i+1:]]
}

// classifyRegion returns the reason string for a suspicious executable region.
func classifyRegion(rwx, unbacked bool) string {
	switch {
	case unbacked && rwx:
		return "RWXかつ非バック実行領域（floating code/シェルコードの可能性）"
	case unbacked:
		return "非バック実行領域（反射型DLL/floating codeの可能性）"
	default:
		// Writable + executable but file-backed: an image (DLL) or a mapped file
		// whose code page was made writable at run time — a hook, a patch, or a
		// runtime that rewrites its own code. It used to read "RWX private", which
		// is the opposite of what it is (private memory is the unbacked case above).
		return "RWXのファイル裏付けあり実行領域（DLL/マップのコード書き換えの可能性）"
	}
}

// BuildMemoryEvent encodes a memory finding into an EventBatch using the same
// "type:<uuid>:<json>" event-ID wire format as process_block (no proto change).
// The server ingestion decodes the "memory:" prefix into event_type='memory'.
func BuildMemoryEvent(agentID string, f MemoryFinding) *v1.EventBatch {
	data, err := json.Marshal(f)
	if err != nil {
		return nil
	}
	eventID := fmt.Sprintf("memory:%s:%s", newEventID(), string(data))
	return &v1.EventBatch{
		AgentId: agentID,
		Events: []*v1.Event{{
			Id:        eventID,
			Timestamp: timestamppb.New(time.Now()),
			Type:      v1.EventType_EVENT_TYPE_LOG,
		}},
	}
}

// skipReason — 1プロセスを走査できなかった理由。
//
// **「開けなかった」の中に2つ入っていました。** 混ぜると、健全な端末でも
// 毎周期ゼロにならない数になり、「中を見られていない端末」の判定に
// 使えません。
type skipReason int

const (
	// skipNone — 走査できました。
	skipNone skipReason = iota
	// skipGone — 走査するまでにプロセスが終了していました。**正常です。**
	skipGone
	// skipDenied — 開こうとして断られました。**この中は見ていません。**
	skipDenied
	// skipProtected — 断られたが、OS の保護プロセス（PPL）でした。
	// **SYSTEM でも開けないのが OS の設計で、どの Windows でも同じです。**
	// skipDenied に入れると、全 Windows 端末が恒常的に failed になり、
	// 本当に見えていない端末がその中に埋もれます（P1-22 項目 6）。
	skipProtected
)

// countSkip は走査できなかった理由を数え、飛ばしたなら true を返す。
// OS ごとの走査ループで同じ振り分けを書き写さないため、ここに 1 つだけ置く。
func (s *MemoryScanStats) countSkip(r skipReason) bool {
	switch r {
	case skipDenied:
		// **開こうとして断られました。** この中は見ていません。
		s.SkippedUnreadable++
	case skipGone:
		// 走査するまでに終了していました。**正常です。**
		s.SkippedGone++
	case skipProtected:
		// OS の保護プロセス。数えるが、見えていない端末の印にはしない。
		s.SkippedProtected++
	default:
		return false
	}
	return true
}

// classifySkip maps an open error to the reason.
//
// **既定は skipDenied です。** 分からない失敗を「正常」に倒すと、
// 見えていないことが健全と同じ姿になります —— このキャンペーンが
// 扱ってきた失敗そのものです。
func classifySkip(err error) skipReason {
	if err == nil {
		return skipNone
	}
	if errors.Is(err, fs.ErrNotExist) {
		return skipGone
	}
	return skipDenied
}
