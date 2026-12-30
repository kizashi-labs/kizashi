//go:build windows

package windows

import (
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/edr-platform/agent/internal/collector"
	"github.com/edr-platform/agent/internal/pidcache"
	etw "github.com/edr-platform/agent/internal/platform/windows/etw"
	"github.com/google/uuid"
	"golang.org/x/sys/windows"
)

const (
	// kernelProcessGUID is the Microsoft-Windows-Kernel-Process (manifest) ETW
	// provider. Still used by the image-load collector. The process collector
	// itself now uses the NT Kernel Logger (see startETW), because the manifest
	// ProcessStart event does NOT carry CommandLine — its absence forced a
	// post-hoc OpenProcess/PEB read that races (and loses) for short-lived
	// processes.
	kernelProcessGUID = "{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}"

	// NT Kernel Logger Process events are MOF/classic: the opcode (not an
	// EventID) distinguishes start from end. Its ProcessStart carries the
	// CommandLine captured in-kernel at creation, so it is present even for
	// very short-lived processes.
	kpOpcodeStart = 1
	kpOpcodeEnd   = 2
)

// reestablishBackoff is how long the kernel-session supervisor waits before
// re-opening the NT Kernel Logger after it was stopped out from under us.
const reestablishBackoff = 5 * time.Second

// ETWProcessCollector implements ProcessCollector using ETW on Windows.
type ETWProcessCollector struct {
	cancel context.CancelFunc
	out    chan<- collector.ProcessEvent

	// enrichQ は ETW の callback から補完の goroutine へ渡す列（台帳 P1-22、案 A）。
	// nil なら callback の中で補完する（試験と、ETW を使わない経路）。
	enrichQ *enrichQueue

	// live は create で送ったプロセスの素性（名前・パス・親・利用者名）。同じ PID の
	// terminate で埋めてから消す（liveProcs の注記）。
	live liveProcs

	mu          sync.Mutex // guards etwSession/etwConsumer (supervisor vs teardown)
	etwSession  *etw.RealTimeSession
	etwConsumer *etw.Consumer
}

func NewETWProcessCollector() *ETWProcessCollector {
	return &ETWProcessCollector{}
}

func (c *ETWProcessCollector) Start(ctx context.Context, out chan<- collector.ProcessEvent) error {
	c.out = out
	ctx, c.cancel = context.WithCancel(ctx)

	// readCommandLine reads each process's PEB via OpenProcess(PROCESS_VM_READ);
	// SeDebugPrivilege is required to open processes owned by other users, else
	// CommandLine comes back empty for them. Enable it once before enrichment.
	EnableSeDebugPrivilege()
	// 4688（プロセス作成の監査）を購読し、ETW が 512 文字で切ったコマンドラインを補う
	// 材料にする（cmdline_audit_windows.go）。監査ポリシーが無効なら何も届かない。
	startCmdlineAudit(ctx)

	// Real-time ETW (NT Kernel Logger) captures every process start/stop with no
	// polling gaps and the parent PID + in-kernel CommandLine (present even for
	// very short-lived processes the polling collector misses). It attempts to
	// start by DEFAULT and falls back to polling automatically on any failure
	// (non-admin, session error), so the default is safe on every endpoint. Set
	// EDR_AGENT_ETW_PROCESS=0 to force the legacy polling path.
	if etwProcessEnabled() {
		if err := c.startETW(ctx); err != nil {
			slog.Warn("ETWプロセス監視を開始できませんでした。ポーリングにフォールバックします", "error", err)
		} else {
			slog.Info("ETWプロセス監視を開始しました (NT Kernel Logger)")
			return nil
		}
	}
	go c.pollProcessEvents(ctx)
	return nil
}

// etwEnabled reports whether the OPT-IN ETW sensors (registry, image-load,
// script, remote-thread, named-pipe, PS-module) are enabled. These remain
// opt-in via EDR_AGENT_ETW: unlike the process collector, the ETW registry
// collector degrades to a no-op (not the mature RegNotify path) if its session
// can't start, so it stays gated to avoid regressing non-admin endpoints.
func etwEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("EDR_AGENT_ETW"))) {
	case "1", "true", "yes":
		return true
	}
	return false
}

// etwNetworkEnabled は、ネットワークと DNS の ETW 経路を試すかどうかです。
//
// ★**既定で有効（2026-11-10、利用者の判断）。** 以前は EDR_AGENT_ETW の
// opt-in で、既定の端末はポーリング（TCP 表）と生ソケット（DNS）だけでした。
// 生ソケットは送り主のプロセスを知らないので、**既定の Windows 端末の DNS
// には pid も利用者名も付かず**（検証環境の WIN-ENDPOINT-02 で 0%）、サーバの
// UEBA は利用者名の無いイベントを入口で捨てます。
//
// どちらの収集器も ETW を始められなければ従来の経路へ自動で戻る
// （network: TCP 表のポーリング、DNS: 生ソケット）ので、プロセスの ETW
// （etwProcessEnabled）と同じく既定で有効にしても見える範囲は減りません。
// 重いセンサー（DLL 読み込み・スレッド注入・PowerShell・レジストリ・認証）は
// 今までどおり EDR_AGENT_ETW の opt-in のまま。
//
// 止めるときは EDR_AGENT_ETW_NETWORK を 0/false/no/off に。
func etwNetworkEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("EDR_AGENT_ETW_NETWORK"))) {
	case "0", "false", "no", "off":
		return false
	}
	return true
}

// etwProcessEnabled reports whether the real-time ETW process collector should
// attempt to start. It defaults ON (opt-OUT) because startETW falls back to
// polling automatically on any failure, so ETW is a safe default that only
// upgrades visibility (real-time, gap-free, PPID + in-kernel CommandLine). Set
// EDR_AGENT_ETW_PROCESS to 0/false/no/off to force the legacy polling path.
func etwProcessEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("EDR_AGENT_ETW_PROCESS"))) {
	case "0", "false", "no", "off":
		return false
	}
	return true
}

// ETWProcessEnabled reports whether the opt-in ETW sensors are enabled. It gates
// the registry collector's wiring (and mirrors etwEnabled); the process
// collector no longer depends on it (it defaults to ETW — see etwProcessEnabled).
func ETWProcessEnabled() bool { return etwEnabled() }

// etwSensorsEnabled reports whether the ADDITIVE ETW sensors — remote-thread
// injection, image-load/DLL side-loading, PowerShell ScriptBlock, PowerShell
// Module-logging, and named-pipe creation — should start. Unlike the registry
// collector (which would REPLACE the mature RegNotify path) and the
// auth/dns/network ETW transports (which swap an already-working collector),
// these five are PURELY ADDITIVE: each is the only sensor for its technique
// (T1055, T1574.001/.002, T1059.001, and Cobalt-Strike named-pipe C2), and each
// degrades to a no-op if its ETW session can't start (e.g. non-admin), so there
// is no path to regress. They therefore default ON (opt-OUT) to close a large
// default-coverage gap that previously required EDR_AGENT_ETW=1. Set
// EDR_AGENT_ETW_SENSORS to 0/false/no/off to disable them; the broader
// EDR_AGENT_ETW=1 still force-enables everything (including registry/transport).
func etwSensorsEnabled() bool {
	if etwEnabled() {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("EDR_AGENT_ETW_SENSORS"))) {
	case "0", "false", "no", "off":
		return false
	}
	return true
}

// enrichProcessFromHandle fills CommandLine, Username, file hashes and (if the
// ETW event lacked it) the image path for a live process by opening a handle.
// Best-effort: a process that already exited is left with only its event-derived
// fields. Mirrors the polling collector's per-process enrichment so process
// telemetry under ETW is a superset of polling (same fields + real-time + PPID).
func enrichProcessFromHandle(evt *collector.ProcessEvent) {
	// PROCESS_VM_READ is required for readCommandLine to read the PEB. Fall back to
	// limited rights (image/user/hashes only, no command line) for protected
	// processes where VM_READ is denied — matching the polling collector.
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, evt.PID)
	if err != nil {
		handle, err = windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, evt.PID)
		if err != nil {
			return
		}
	}
	defer windows.CloseHandle(handle)

	// Resolve the full image path from the live process. The NT Kernel Logger
	// reports ImageFileName as a bare basename ("proc.exe") for many processes,
	// and a bare basename resolves against the agent service's CWD (System32) when
	// read from disk — so file-based enrichment (hashes, PE VERSIONINFO) silently
	// fails for any binary OUTSIDE System32, exactly the renamed-binary / LOLBin
	// case in user/temp dirs that PE version info is meant to catch (verified on a
	// live box 2026-07-02: System32 procs got OriginalFileName, a renamed exe in
	// C:\Users did not). Upgrade a bare basename to the resolved full path; the
	// server's basename fallback still covers the handle-less short-lived case
	// where ImagePath necessarily stays a basename.
	if evt.ImagePath == "" || !strings.ContainsAny(evt.ImagePath, `\/`) {
		var buf [windows.MAX_PATH]uint16
		size := uint32(windows.MAX_PATH)
		if err := windows.QueryFullProcessImageName(handle, 0, &buf[0], &size); err == nil {
			evt.ImagePath = windows.UTF16ToString(buf[:size])
		}
	}
	// ETW のコマンドラインは 512 文字（UTF-16 単位）で切れて届く。上限まで埋まって
	// いれば PEB の全文で補う（先頭がカーネルの記録と一致するときだけ。詳細は
	// collector.CompleteCommandLine）。
	if evt.CommandLine == "" || collector.MayBeETWTruncated(evt.CommandLine) {
		evt.CommandLine = collector.CompleteCommandLine(evt.CommandLine, readCommandLine(handle))
	}
	// 作業ディレクトリ（Sigma CurrentDirectory、台帳 P4-38）。カーネルの
	// ProcessStart には載らないので、コマンドラインの補完と同じく PEB から読む。
	// VM_READ の無い handle（保護プロセス）や終わったプロセスでは空のまま。
	if evt.CurrentDirectory == "" {
		evt.CurrentDirectory = readCurrentDirectory(handle)
	}
	if evt.Username == "" || evt.IntegrityLevel == "" || evt.LogonID == "" {
		var token windows.Token
		if err := windows.OpenProcessToken(handle, windows.TOKEN_QUERY, &token); err == nil {
			defer token.Close()
			if evt.Username == "" {
				if user, err := token.GetTokenUser(); err == nil {
					if account, domain, _, err := user.User.Sid.LookupAccount(""); err == nil {
						evt.Username = domain + "\\" + account
					}
				}
			}
			if evt.IntegrityLevel == "" {
				evt.IntegrityLevel = tokenIntegrityLevel(token)
			}
			if evt.LogonID == "" {
				evt.LogonID = tokenLogonID(token)
			}
		}
	}
	if evt.ImagePath != "" {
		evt.Hashes = computeHashes(evt.ImagePath)
	}
	if evt.ProcessName == "" {
		evt.ProcessName = filepath_base(evt.ImagePath)
	}
}

// imagePathFromCommandLine extracts argv[0] (the image path) from a Windows
// command line. The NT Kernel Logger captures CommandLine in-kernel at process
// creation, and its argv[0] is the full image path — a race-free source when the
// event's ImageFileName is only a basename and the process handle can't be queried
// for the full path. Returns "" unless argv[0] looks like a real path (contains a
// separator), so a bare "proc.exe arg" command line is not mistaken for a path.
func imagePathFromCommandLine(cmd string) string {
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return ""
	}
	var path string
	if cmd[0] == '"' {
		if end := strings.IndexByte(cmd[1:], '"'); end >= 0 {
			path = cmd[1 : 1+end]
		} else {
			return "" // unbalanced quote
		}
	} else if sp := strings.IndexByte(cmd, ' '); sp >= 0 {
		path = cmd[:sp]
	} else {
		path = cmd
	}
	if !strings.ContainsAny(path, `\/`) {
		return "" // bare basename, not a resolvable path
	}
	return path
}

// startETW opens the NT Kernel Logger with the PROCESS flag and streams its
// ProcessStart/End events. Unlike Microsoft-Windows-Kernel-Process (manifest),
// the kernel logger's ProcessStart event carries the full CommandLine captured
// in-kernel at creation — so even a process that exits microseconds later still
// reports its command line (no OpenProcess/PEB race). Any failure is returned
// so the caller can fall back to polling.
//
// The kernel logger is a singleton "NT Kernel Logger" session; the library's
// Start() transparently stops a pre-existing one. Network/DNS/image-load
// collectors use separate manifest-provider sessions, so they do not conflict.
func (c *ETWProcessCollector) startETW(ctx context.Context) error {
	// Establish synchronously so the caller can fall back to polling if ETW is
	// unavailable on this host (the first failure is returned).
	// ★列は consumer を始める**前**に作る（PR #2169 のレビュー）。consumer.Start は
	// ProcessTrace を goroutine で走らせてから戻るので、後から c.enrichQ を書くと
	// 最初の callback と読み書きが競合し、その間の callback は列なしで補完して
	// callback を止める。
	q := newEnrichQueue()
	c.enrichQ = q
	if err := c.establishKernelSession(ctx); err != nil {
		c.enrichQ = nil
		return err
	}
	c.startEnrichWorker(ctx, q)
	// Supervise: the NT Kernel Logger is a singleton, so any other tool that
	// opens it (a diagnostic harness, another agent) transparently stops OUR
	// session and the ProcessTrace loop returns. Without recovery this
	// permanently silences process telemetry — observed 2026-06-25 when
	// etw-verify's kernel session stopped the production agent's, leaving only
	// file events flowing until a manual service restart. Re-establish until Stop.
	GoSupervised(func() { c.superviseKernelSession(ctx) })
	return nil
}

// establishKernelSession opens the NT Kernel Logger (PROCESS flag) and starts a
// consumer feeding handleKernelProcessEvent. On success the session/consumer are
// stored under mu for the supervisor and teardown to manage.
func (c *ETWProcessCollector) establishKernelSession(ctx context.Context) error {
	session := etw.NewKernelRealTimeSession(etw.EVENT_TRACE_FLAG_PROCESS)
	if err := session.Start(); err != nil {
		return fmt.Errorf("start kernel logger (process): %w", err)
	}

	consumer := etw.NewRealTimeConsumer(ctx).FromSessions(session)
	consumer.EventCallback = func(e *etw.Event) error {
		c.handleKernelProcessEvent(e)
		return nil
	}
	if err := consumer.Start(); err != nil {
		_ = session.Stop()
		return fmt.Errorf("start consumer: %w", err)
	}

	c.mu.Lock()
	c.etwSession = session
	c.etwConsumer = consumer
	c.mu.Unlock()
	return nil
}

// superviseKernelSession keeps the kernel-logger session alive for the life of
// ctx. consumer.Wait() (the embedded WaitGroup) unblocks when ProcessTrace
// returns — i.e. the session was stopped, whether by our own Stop() or by an
// external takeover of the singleton kernel logger. On an unexpected stop it
// re-establishes after a short backoff; on ctx cancel it tears down and exits.
func (c *ETWProcessCollector) superviseKernelSession(ctx context.Context) {
	for {
		c.mu.Lock()
		consumer := c.etwConsumer
		c.mu.Unlock()

		// No live consumer (a prior re-establish failed) — retry with backoff.
		if consumer == nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(reestablishBackoff):
			}
			if err := c.establishKernelSession(ctx); err != nil {
				slog.Warn("ETWプロセスセッションの再確立に失敗しました。リトライします", "error", err)
			}
			continue
		}

		traceEnded := make(chan struct{})
		go func() { consumer.Wait(); close(traceEnded) }()

		select {
		case <-ctx.Done():
			c.teardownETW()
			return
		case <-traceEnded:
			if ctx.Err() != nil {
				c.teardownETW()
				return
			}
			// Unexpected stop. teardownETW clears etwConsumer so the next loop
			// iteration re-establishes via the consumer==nil branch.
			slog.Warn("ETWプロセスセッションが外部要因で停止しました。再確立します")
			// 止まっていた間の起動・終了は届かない。それより前に覚えた素性は、
			// 終了に載せない（procLossEpoch の注記）。
			procLossEpoch.Add(1)
			c.teardownETW()
		}
	}
}

// teardownETW stops and clears the current session/consumer. Idempotent and safe
// to call on an already-stopped session (errors are ignored).
func (c *ETWProcessCollector) teardownETW() {
	c.mu.Lock()
	consumer, session := c.etwConsumer, c.etwSession
	c.etwSession, c.etwConsumer = nil, nil
	c.mu.Unlock()

	if consumer != nil {
		_ = consumer.Stop()
	}
	if session != nil {
		_ = session.Stop()
	}
}

// kpPropDumpOnce logs the property keys of the first ProcessStart event so the
// MOF field mapping below can be confirmed against the live kernel schema.
var kpPropDumpOnce sync.Once

// handleKernelProcessEvent converts an NT Kernel Logger Process event (MOF)
// into a ProcessEvent. The event is keyed by opcode (start/end), and its
// ProcessStart carries CommandLine directly — so unlike the manifest provider
// the command line is present without any OpenProcess/PEB read, even for
// short-lived processes. Enrichment is still used to add Username and file
// hashes (and to backfill any field the event lacked) for live processes.
func (c *ETWProcessCollector) handleKernelProcessEvent(e *etw.Event) {
	defer func() {
		if r := recover(); r != nil {
			slog.Warn("ETWイベント処理でパニックを回復しました", "panic", r)
		}
	}()

	switch e.System.Opcode.Value {
	case kpOpcodeStart:
		kpPropDumpOnce.Do(func() {
			keys := make([]string, 0, len(e.EventData))
			for k := range e.EventData {
				keys = append(keys, k)
			}
			slog.Info("[kernel-process] ProcessStart プロパティ確認", "keys", strings.Join(keys, ","))
		})

		evt := collector.ProcessEvent{
			ID:        uuid.New().String(),
			Timestamp: time.Now(),
			PID:       kpUint32(e, "ProcessId"),
			PPID:      kpUint32(e, "ParentId"),
			Action:    "create",
		}
		if img, ok := e.GetPropertyString("ImageFileName"); ok && img != "" {
			evt.ImagePath = img
			evt.ProcessName = filepath_base(img)
		} else {
			// 名前の無い ProcessStart。それでも親と開始時刻は覚える（RememberStart の注記）。
			procStartNoImage.Add(1)
		}
		if cl, ok := e.GetPropertyString("CommandLine"); ok && cl != "" {
			evt.CommandLine = cl // captured in-kernel at creation — no race
		}
		// ★**親と開始時刻は、補完より前に覚える（台帳 P1-22）。** 下の補完は
		// 実行体のハッシュを計算し、4688 の全文を最大 cmdlineAuditWait 待つ。
		// ここで覚えないと、その間に届いた「子の最初のスレッド」が親を引けず、
		// 注入として送られる。2026-11-20、1.4.48 の ENDPOINT-01 で送った 42 件の
		// うち 40 件がこの形だった（services → svchost、ssm-document-worker →
		// powershell など）。名前はカーネルの値（素の basename のことがある）で、
		// 補完のあとにもう一度覚えて実体のパスに書き換える。
		pidcache.Default.RememberStart(evt.PID, evt.ImagePath, etwEventTime(e), evt.PPID)
		if t := etwEventTime(e); !t.IsZero() {
			noteProcStartLag(time.Since(t))
			if lag := time.Since(t); lag > 3*time.Second {
				procStartLagGT1s.Add(1)
				procStartLagGT3s.Add(1)
			} else if lag > time.Second {
				procStartLagGT1s.Add(1)
			}
		}
		sidVal, sidOK := e.GetPropertyString("UserSID")
		c.dispatch(pendingProcEvent{evt: evt, at: etwEventTime(e), sid: sidVal, sidOK: sidOK})
	case kpOpcodeEnd:
		evt := collector.ProcessEvent{
			ID:        uuid.New().String(),
			Timestamp: time.Now(),
			PID:       kpUint32(e, "ProcessId"),
			Action:    "terminate",
		}
		// PID は再利用される。消さないと、後から**前の持ち主の名前**を返す
		// （台帳: Windows の親 PID 取り違え）。**補完を待たずにここで**印を付ける。
		// ★終了の時刻は ETW のタイムスタンプで持つ（スレッドの時刻と同じ時計で比べる。
		// pidcache.ForgetAt の注記。台帳 P1-22）。
		pidcache.Default.ForgetAt(evt.PID, etwEventTime(e))
		// 送り出しは列を通す（同じ PID の create より先に terminate が出ないように）。
		c.dispatch(pendingProcEvent{evt: evt})
	}
}

// pendingProcEvent は補完を待つ 1 件。terminate は補完せず、順序を保つためだけに列を通す。
type pendingProcEvent struct {
	evt   collector.ProcessEvent
	at    time.Time // ProcessStart の ETW の時刻（RefineImage で世代を確かめる）
	sid   string
	sidOK bool
	// skipEnrich は、列が長すぎて補完を諦めた印。**列からは外さない**（順序を保つ）。
	skipEnrich bool
	// epoch は callback で列へ渡した時点の procLossEpoch（liveProcs が見る）。
	epoch uint64
}

// 補完の列の長さ。softCap を超えた分は補完せずに（列の順は保ったまま）送る。
// 補完を飛ばした分は数 µs で送れるので、列はすぐ縮む。hardCap はそれでも追いつかない
// ときの上限で、超えた分は捨てて数える（送り先の c.out も満杯なら捨てる作りなので同じ扱い）。
const (
	procEnrichSoftCap = 4096
	procEnrichHardCap = 65536
)

var (
	// procEnrichOverflow は列が softCap を超えて、補完せずに送った件数（判定実績の行に出す）。
	procEnrichOverflow atomic.Uint64
	// procEnrichDropped は列が hardCap を超えて捨てた件数。
	procEnrichDropped atomic.Uint64
	// procStartNoImage は ImageFileName が空だった ProcessStart の件数（台帳 P1-22）。
	procStartNoImage atomic.Uint64
	// procStartLagGT1s / GT3s は、ProcessStart を処理した時刻が ETW の時刻より
	// 1 秒・3 秒を超えて遅れた件数（3 秒はスレッドの待ちの長さ。台帳 P1-22）。
	procStartLagGT1s atomic.Uint64
	procStartLagGT3s atomic.Uint64
	// procStartLagMinMs は、判定実績の 1 区切り（10 分）のあいだの「ProcessStart を処理した
	// 壁時計 − その ETW の時刻」の最小値（ms）。処理の遅れの床なので、**負なら ETW の時計が
	// 壁時計より進んでいる**（台帳 P1-22、2026-12-05。長く動いた agent で 2 つの時計がずれ、
	// 終了を壁時計で比べていたために短命な子の最初のスレッドを送っていた）。
	// 区切りごとに procStartLagUnset へ戻す（resetProcStartLagMin）。
	procStartLagMinMs atomic.Int64
)

// procStartLagUnset は「この区切りでまだ測っていない」の印。
const procStartLagUnset = int64(1) << 62

func init() { procStartLagMinMs.Store(procStartLagUnset) }

// noteProcStartLag は区切りの最小値を更新する。
func noteProcStartLag(lag time.Duration) {
	ms := lag.Milliseconds()
	for {
		cur := procStartLagMinMs.Load()
		if ms >= cur || procStartLagMinMs.CompareAndSwap(cur, ms) {
			return
		}
	}
}

// procStartLagMin は区切りの最小値（測っていなければ ok=false）。
func procStartLagMin() (int64, bool) {
	v := procStartLagMinMs.Load()
	return v, v != procStartLagUnset
}

// resetProcStartLagMin は次の区切りのために最小値を戻す（判定実績を出した後に呼ぶ）。
func resetProcStartLagMin() { procStartLagMinMs.Store(procStartLagUnset) }

// enrichQueue は ETW の callback から補完の goroutine へ渡す列。
//
// ★**溢れても順序は崩さない（PR #2169 のレビュー）。** 溢れた分をその場で送ると、
// 列に残った古い create を新しい terminate や、使い回された PID の次の create が
// 追い越す。下流の ParentResolver は create のたびに PID の持ち主を上書きするので、
// 遅れて届いた古い create が前の持ち主を復活させ、以後の子を取り違える。だから
// 溢れた分も列の後ろに並べ、補完だけを飛ばす。
type enrichQueue struct {
	mu      sync.Mutex
	items   []pendingProcEvent
	signal  chan struct{}
	softCap int
	hardCap int
}

func newEnrichQueue() *enrichQueue {
	return &enrichQueue{signal: make(chan struct{}, 1), softCap: procEnrichSoftCap, hardCap: procEnrichHardCap}
}

// push は callback から呼ぶ。待たない。
func (q *enrichQueue) push(p pendingProcEvent) {
	q.mu.Lock()
	switch {
	case len(q.items) >= q.hardCap:
		q.mu.Unlock()
		procEnrichDropped.Add(1)
		// 捨てた 1 件が終了なら、その PID の覚えが残り、次の持ち主の終了に付く。
		procLossEpoch.Add(1)
		return
	case len(q.items) >= q.softCap:
		p.skipEnrich = true
		procEnrichOverflow.Add(1)
	}
	q.items = append(q.items, p)
	q.mu.Unlock()
	select {
	case q.signal <- struct{}{}:
	default:
	}
}

// take は溜まっている分を順に取り出す（空なら nil）。
func (q *enrichQueue) take() []pendingProcEvent {
	q.mu.Lock()
	defer q.mu.Unlock()
	items := q.items
	q.items = nil
	return items
}

func (q *enrichQueue) len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items)
}

// startEnrichWorker は補完を ETW の callback の外で行う goroutine を始める。
//
// ★**なぜ外へ出すのか（台帳 P1-22、案 A、2026-12-01 実測）。** ETW の callback は
// 1 本で、補完（実行体のハッシュ・4688 の全文待ち＝最大 500ms）をその中で順に
// 行っていた。12 秒で 480 本の子を立ち上げると、後ろの ProcessStart がスレッドより
// **3.8〜4.2 秒**遅れて処理され、スレッド側の待ち（3 秒）を超えた子の最初のスレッドが
// 注入として 450 件送られた。親と開始時刻は callback の中で先に覚える（RememberStart）
// ので、補完が遅れても判定は待たされない。
func (c *ETWProcessCollector) startEnrichWorker(ctx context.Context, q *enrichQueue) {
	GoSupervised(func() { c.runEnrichWorker(ctx, q) })
}

// runEnrichWorker は列を順に補完して送り出す。
//
// ★**1 件ごとに止める合図を見る（PR #2169 のレビュー）。** 溜まった分は数千件に
// なりうり、1 件の補完は最大 500ms（4688 待ち）かかる。取り出した分を全部片付けて
// から合図を見ると、止めるのに数分かかり、WaitETWSupervisors の待ちを使い切る。
func (c *ETWProcessCollector) runEnrichWorker(ctx context.Context, q *enrichQueue) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-q.signal:
			for _, p := range q.take() {
				if ctx.Err() != nil {
					return
				}
				c.finishProcEvent(p, !p.skipEnrich)
			}
		}
	}
}

// dispatch は補完の列へ渡す。列が無ければその場で補完する（試験と、ETW を使わない経路）。
func (c *ETWProcessCollector) dispatch(p pendingProcEvent) {
	p.epoch = procLossEpoch.Load()
	if c.enrichQ == nil {
		c.finishProcEvent(p, true)
		return
	}
	c.enrichQ.push(p)
}

// finishProcEvent は（create なら補完してから）送り出す。
func (c *ETWProcessCollector) finishProcEvent(p pendingProcEvent, enrich bool) {
	defer func() {
		if r := recover(); r != nil {
			slog.Warn("プロセスの補完でパニックを回復しました", "panic", r)
		}
	}()
	evt := p.evt
	if evt.Action == "create" && enrich {
		enrichCreatedProcess(&evt, p.sid, p.sidOK)
		// 補完で実体のパスが分かったら、記録の名前だけを書き換える。RememberStart で
		// 覚え直すと、もう終わっていたときに終了の印が消える（RefineImage の注記）。
		pidcache.Default.RefineImage(evt.PID, p.at, evt.PPID, evt.ImagePath)
	}
	switch evt.Action {
	case "create":
		c.live.remember(evt, p.epoch)
	case "terminate":
		c.live.complete(&evt, p.epoch)
	}
	select {
	case c.out <- evt:
	default:
	}
}

// liveProcs は、create で送ったプロセスの素性を同じ PID の terminate へ渡す。
//
// ★**なぜ要るのか（台帳 P4-14、2026-12-11 実測）。** カーネルの ProcessStop から
// 取っているのは PID だけで、Windows の terminate は名前・パス・親・利用者名が
// **すべて空**で送られていた（検証 EC2、2 時間: ENDPOINT-01 107 件・ENDPOINT-02 129 件の
// どれも空。create は 100% 付いている）。process の利用者名が「5 割」に見えたのは、
// create と terminate がほぼ同数だったから。Linux は終了時も eBPF が埋めるので 100%。
//
// 終わった後に OpenProcess で引くことはできないので、create のときに分かったものを
// 覚えておく。**PID だけを鍵にしてよいのは、create と terminate が同じ列を
// 順に通るから**（enrichQueue の注記。補完の goroutine は 1 本）。使い回された PID は
// 前の terminate で消えているか、次の create で上書きされる。列が溢れて create が
// 捨てられた PID は、覚えが無いので空のまま送る（前の持ち主の名前は返さない ——
// 前の持ち主の terminate が先に消している）。
//
// agent より前から動いているプロセスは create を見ていないので、終了は空のまま。
//
// ★**取りこぼしがあると「前の持ち主の終了が消した」が成り立たない（PR #2447 の
// レビュー）。** 前の持ち主の終了と次の持ち主の起動を両方取りこぼすと、次の持ち主の
// 終了に前の持ち主の名前と利用者名が付く。だから取りこぼしのたびに procLossEpoch を
// 進め、**起動を覚えた後に取りこぼしがあった覚えは終了に載せない**（空のまま送る）。
// 時代は callback で列へ渡す時点で付ける（列の中の古いイベントが新しい時代を
// 名乗らないように）。数えているのは列の hardCap で捨てた分とカーネルの
// セッションが止まった分。ETW のバッファで失われた分は 1 件ごとには分からない。
type liveProcs struct {
	mu sync.Mutex
	m  map[uint32]liveProc
	// full は上限に当たって覚えなかった件数。terminate を取りこぼすと覚えが残るので、
	// 上限で止める（消し方を推測しない）。
	full atomic.Uint64
}

type liveProc struct {
	name, path, user string
	ppid             uint32
	epoch            uint64
}

// procLossEpoch は、プロセスの起動・終了を取りこぼしうることが起きるたびに進む
// （liveProcs の注記）。
var procLossEpoch atomic.Uint64

// liveProcsStale は、取りこぼしの後なので覚えを終了に載せなかった件数。
var liveProcsStale atomic.Uint64

// liveProcsCap は覚える上限。生きているプロセスは多くても数千なので、これに当たるのは
// terminate を取りこぼし続けたときだけ。
const liveProcsCap = 65536

func (l *liveProcs) remember(evt collector.ProcessEvent, epoch uint64) {
	if evt.PID == 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = make(map[uint32]liveProc)
	}
	if _, ok := l.m[evt.PID]; !ok && len(l.m) >= liveProcsCap {
		l.full.Add(1)
		return
	}
	l.m[evt.PID] = liveProc{name: evt.ProcessName, path: evt.ImagePath, user: evt.Username, ppid: evt.PPID, epoch: epoch}
}

// complete は terminate の空欄を、同じ PID の create で覚えたもので埋めて、覚えを消す。
// 既に入っている欄は書き換えない。覚えた後に取りこぼしがあれば（epoch が違えば）
// 埋めない —— 覚えが前の持ち主のものかもしれない。
func (l *liveProcs) complete(evt *collector.ProcessEvent, epoch uint64) {
	l.mu.Lock()
	p, ok := l.m[evt.PID]
	if ok {
		delete(l.m, evt.PID)
	}
	l.mu.Unlock()
	if !ok {
		return
	}
	if p.epoch != epoch {
		liveProcsStale.Add(1)
		return
	}
	if evt.ProcessName == "" {
		evt.ProcessName = p.name
	}
	if evt.ImagePath == "" {
		evt.ImagePath = p.path
	}
	if evt.Username == "" {
		evt.Username = p.user
	}
	if evt.PPID == 0 {
		evt.PPID = p.ppid
	}
}

// enrichCreatedProcess は ProcessStart の補完（以前は callback の中で順に行っていたもの）。
func enrichCreatedProcess(evt *collector.ProcessEvent, sidVal string, sidOK bool) {
	// Enrich Username and file hashes (and backfill ImagePath/CommandLine only
	// if the event lacked them) for live processes. CommandLine already comes
	// from the kernel event, so a short-lived process keeps its command line
	// even when the OpenProcess enrichment below fails because it has exited.
	enrichProcessFromHandle(evt)
	// Last-resort full-path resolution (see the history in git blame: the
	// kernel ImageFileName is frequently a bare basename and
	// QueryFullProcessImageName can fail for fresh interactive processes; the
	// in-kernel CommandLine carries the full path as argv[0]).
	if evt.ImagePath == "" || !strings.ContainsAny(evt.ImagePath, `\/`) {
		if p := imagePathFromCommandLine(evt.CommandLine); p != "" {
			evt.ImagePath = p
			if evt.Hashes == (collector.FileHashes{}) {
				evt.Hashes = computeHashes(p)
			}
		}
	}
	// PE VERSIONINFO reads from the image on disk, so it works even after exit.
	enrichVersionInfo(evt)
	collector.CompleteFromAudit(evt, cmdlineAudit, cmdlineAuditWait, time.Sleep)
	// トークンが開けなかった（すぐ終わった）プロセスの利用者名は、イベントに
	// 載っている UserSID から補う。4688 より先に見る（collector.UsernameFromKernelUserSID）。
	if sidOK {
		collector.CompleteUserFromKernel(evt, sidVal, sidAccountName)
	}
	collector.CompleteUserFromAudit(evt, cmdlineAudit, sidAccountName)
}

// etwEventTime はイベントが起きた時刻（ETW ヘッダのタイムスタンプ）を返す。
// 入っていなければゼロ値 —— **いまの時刻で埋めない**（「分からない」を
// 「たったいま」と書かないため）。
func etwEventTime(e *etw.Event) time.Time {
	return e.System.TimeCreated.SystemTime
}

// kpUint32 reads a numeric MOF property as uint32 (0 if absent/unparseable).
func kpUint32(e *etw.Event, name string) uint32 {
	s, ok := e.GetPropertyString(name)
	if !ok {
		return 0
	}
	v, err := strconv.ParseUint(strings.TrimSpace(s), 0, 32)
	if err != nil {
		return 0
	}
	return uint32(v)
}

// pollProcessEvents uses Windows Management Instrumentation (WMI) to
// monitor process creation/termination events. This is a fallback for
// environments where ETW session creation requires elevated privileges.
func (c *ETWProcessCollector) pollProcessEvents(ctx context.Context) {
	// Track known PIDs to detect new processes
	known := make(map[uint32]bool)

	// Seed with current processes
	procs, _ := enumProcesses()
	for _, pid := range procs {
		known[pid] = true
	}

	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			current, err := enumProcesses()
			if err != nil {
				continue
			}

			currentSet := make(map[uint32]bool)
			for _, pid := range current {
				currentSet[pid] = true
				if !known[pid] {
					// New process detected
					if evt, err := buildProcessEvent(pid, "create"); err == nil {
						select {
						case c.out <- evt:
						default:
						}
					}
				}
			}

			for pid := range known {
				if !currentSet[pid] {
					evt := collector.ProcessEvent{
						ID:        uuid.New().String(),
						Timestamp: time.Now(),
						PID:       pid,
						Action:    "terminate",
					}
					// ETW の経路と同じく、終了したら記録に印を付ける。**走査の
					// 経路だけ落とし忘れると、終わったプロセスがいつまでも
					// 引けてしまい**、PID が再利用されたときに前の持ち主の名前を
					// 返す（Lookup は seen では期限切れにしない）。
					pidcache.Default.Forget(pid)
					select {
					case c.out <- evt:
					default:
					}
				}
			}

			known = currentSet
		}
	}
}

func (c *ETWProcessCollector) Stop() error {
	if c.cancel != nil {
		c.cancel()
	}
	return nil
}

// ─── Helpers ──────────────────────────────────────────────────

func enumProcesses() ([]uint32, error) {
	var pids [4096]uint32
	var bytesReturned uint32

	ntdll := windows.NewLazySystemDLL("psapi.dll")
	enumProc := ntdll.NewProc("EnumProcesses")

	ret, _, err := enumProc.Call(
		uintptr(unsafe.Pointer(&pids[0])),
		uintptr(len(pids)*4),
		uintptr(unsafe.Pointer(&bytesReturned)),
	)
	if ret == 0 {
		return nil, err
	}

	count := bytesReturned / 4
	result := make([]uint32, count)
	copy(result, pids[:count])
	return result, nil
}

func buildProcessEvent(pid uint32, action string) (collector.ProcessEvent, error) {
	evt := collector.ProcessEvent{
		ID:        uuid.New().String(),
		Timestamp: time.Now(),
		PID:       pid,
		Action:    action,
	}

	handle, err := windows.OpenProcess(
		windows.PROCESS_QUERY_LIMITED_INFORMATION,
		false,
		pid,
	)
	if err != nil {
		return evt, err
	}
	defer windows.CloseHandle(handle)

	// Get image path
	var buf [windows.MAX_PATH]uint16
	size := uint32(windows.MAX_PATH)
	if err := windows.QueryFullProcessImageName(handle, 0, &buf[0], &size); err == nil {
		evt.ImagePath = windows.UTF16ToString(buf[:size])
		// kernel ETW が使えない端末（走査で拾う経路）でも引き当てられるように
		// 覚えておく。**開始時刻はここでは分からないのでゼロ値を渡す** ——
		// 観測した時刻を開始時刻として書くと、ずっと走っているプロセスを
		// 「たったいま始まった」と報告することになる（齢が作り話になる）。
		if action != "terminate" {
			pidcache.Default.Remember(pid, evt.ImagePath, time.Time{})
		}
	}

	// Get username via token
	var token windows.Token
	if err := windows.OpenProcessToken(handle, windows.TOKEN_QUERY, &token); err == nil {
		defer token.Close()
		if user, err := token.GetTokenUser(); err == nil {
			if account, domain, _, err := user.User.Sid.LookupAccount(""); err == nil {
				evt.Username = domain + "\\" + account
			}
		}
	}

	// Compute file hashes
	if evt.ImagePath != "" {
		evt.Hashes = computeHashes(evt.ImagePath)
	}

	evt.ProcessName = filepath_base(evt.ImagePath)
	return evt, nil
}

func computeHashes(path string) collector.FileHashes {
	// **os.Open は使いません**（openSharedRead の説明を参照）。実行中の
	// バイナリを掴むと、更新やアンインストールを妨げます。
	f, err := openSharedRead(path)
	if err != nil {
		// 空のハッシュと「取れなかった」は、イベントに載ると同じ姿です。
		// サーバのハッシュ IOC 照合は、一致しなかったのではなく照合する
		// ものが無かったのに、黙って通します。
		slog.Debug("プロセス実行ファイルのハッシュを取れませんでした。"+
			"このイベントはハッシュ無しで送られ、ハッシュ IOC には当たりません",
			"path", path, "error", err)
		return collector.FileHashes{}
	}
	defer f.Close()

	md5h := md5.New()
	sha1h := sha1.New()
	sha256h := sha256.New()

	w := io.MultiWriter(md5h, sha1h, sha256h)
	if _, err := io.Copy(w, f); err != nil {
		slog.Debug("プロセス実行ファイルを読み切れませんでした。"+
			"このイベントはハッシュ無しで送られ、ハッシュ IOC には当たりません",
			"path", path, "error", err)
		return collector.FileHashes{}
	}

	return collector.FileHashes{
		MD5:    fmt.Sprintf("%x", md5h.Sum(nil)),
		SHA1:   fmt.Sprintf("%x", sha1h.Sum(nil)),
		SHA256: fmt.Sprintf("%x", sha256h.Sum(nil)),
	}
}

func filepath_base(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '\\' || path[i] == '/' {
			return path[i+1:]
		}
	}
	return path
}

// sidAccountName は SID を `domainccount` に引く。トークンから読む経路
// （enrichProcessFromHandle の LookupAccount）と同じ形にするため、同じ API を使う。
// 同じ SID は何度も来る（SYSTEM・サービスのアカウント）ので覚えておく。
var sidNames sync.Map // string -> string

func sidAccountName(s string) (string, bool) {
	if v, ok := sidNames.Load(s); ok {
		name := v.(string)
		return name, name != ""
	}
	sid, err := windows.StringToSid(s)
	if err != nil {
		return "", false
	}
	account, domain, _, err := sid.LookupAccount("")
	if err != nil || account == "" {
		// 引けない SID は覚えない（一時的な失敗かもしれない）。
		return "", false
	}
	name := domain + "\\" + account
	if domain == "" {
		name = account
	}
	sidNames.Store(s, name)
	return name, true
}
