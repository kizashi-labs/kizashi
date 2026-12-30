//go:build windows

package windows

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"syscall"
	"time"
	"unsafe"

	"github.com/edr-platform/agent/internal/collector"
	winsys "golang.org/x/sys/windows"
)

var (
	modWevtapi       = winsys.NewLazySystemDLL("wevtapi.dll")
	procEvtQuery     = modWevtapi.NewProc("EvtQuery")
	procEvtSubscribe = modWevtapi.NewProc("EvtSubscribe")
	procEvtNext      = modWevtapi.NewProc("EvtNext")
	procEvtRender    = modWevtapi.NewProc("EvtRender")
	procEvtClose     = modWevtapi.NewProc("EvtClose")

	// syscall.Proc.Call always hands back GetLastError, success or failure. When a
	// Win32 call returns FALSE without setting an error code, we would otherwise
	// read whatever the previous call on this thread left behind and report it as
	// the cause — instrumentation that cries wolf. Zero it first so the errno we
	// log is genuinely EvtNext's.
	modKernel32      = winsys.NewLazySystemDLL("kernel32.dll")
	procSetLastError = modKernel32.NewProc("SetLastError")
)

const (
	evtQueryChannelPath        = 0x1
	evtRenderEventXml          = 1
	evtSubscribeToFutureEvents = 1

	// EvtNext returns FALSE for both of these, and they mean opposite things.
	// Conflating them is what stranded every subscribed auth event: see drain().
	errorNoMoreItems = 259  // ERROR_NO_MORE_ITEMS — batch exhausted (normal)
	errorTimeout     = 1460 // ERROR_TIMEOUT — pending, not yet materialised
	// ERROR_INVALID_OPERATION is how a SUBSCRIPTION handle reports "nothing
	// available right now" — it is the normal empty result here, not a fault.
	// Established on the validation host 2026-08-05: it appears on the first sweep
	// over an idle subscription, survives SetLastError(0) (so it is genuinely
	// EvtNext's), and events continue to be delivered normally afterwards. Logging
	// it as a failure was the instrumentation crying wolf.
	errorInvalidOperation = 4317

	// evtNextTimeoutMS stays 0: draining is driven by the signal event plus the
	// periodic sweep in consumeSubscription, not by blocking inside EvtNext.
	//
	// A 200ms value was tried on the validation host first, on the theory that
	// Timeout=0 was stranding events. It was NOT the cause — the same
	// ERROR_INVALID_OPERATION appeared at 0 — and the A/B showed the sweep alone
	// restores delivery. Recorded so the timeout is not "fixed" again.
	evtNextTimeoutMS = 0

	// authSubscribeSweepEvery is how often the loop drains even without a signal,
	// so a batch the auto-reset signal already consumed cannot be stranded.
	authSubscribeSweepEvery = 2 * time.Second
)

// WindowsAuthCollector monitors authentication events via the Windows Security Event Log.
// It polls every 10 seconds and filters for logon (4624), failed logon (4625),
// logoff (4634), privilege escalation (4672), and explicit-credential logon (4648).
type WindowsAuthCollector struct {
	cancel context.CancelFunc
	// failures counts consecutive query failures so the warning is logged on the
	// first one and then only periodically, rather than every 10s forever.
	failures int
	// lastLogged rate-limits per-stage drain failures (see logOnce). Only touched
	// from the single consumeSubscription goroutine.
	lastLogged map[string]time.Time
}

// logQueryFailure surfaces a Security-log read failure without flooding the log:
// the first failure and then roughly every 5 minutes (30 polls at 10s).
func (c *WindowsAuthCollector) logQueryFailure(err error) {
	c.failures++
	if c.failures == 1 || c.failures%30 == 0 {
		slog.Warn("Securityイベントログを読めません。認証イベント(4625等)が収集されず、"+
			"ブルートフォース検知(T1110)が機能しません。管理者権限と監査ポリシを確認してください",
			"error", err, "連続失敗回数", c.failures)
	}
}

// NewWindowsAuthCollector creates a new Windows authentication event collector.
func NewWindowsAuthCollector() *WindowsAuthCollector {
	return &WindowsAuthCollector{}
}

// Start begins collecting auth events. With EDR_AGENT_ETW opted in, the Security
// log is consumed in real time via EvtSubscribe (push), instead of the default
// 10s polling — failed-logon bursts and lateral-movement logons are surfaced
// immediately. Any failure falls back to polling.
func (c *WindowsAuthCollector) Start(ctx context.Context, out chan<- collector.AuthEvent) error {
	ctx, c.cancel = context.WithCancel(ctx)
	if etwEnabled() {
		if err := c.subscribe(ctx, out); err != nil {
			slog.Warn("認証イベントのEvtSubscribe購読を開始できませんでした。ポーリングにフォールバックします", "error", err)
		} else {
			slog.Info("認証イベントをEvtSubscribeでリアルタイム購読します (Security)")
			return nil
		}
	}
	go c.run(ctx, out)
	return nil
}

// subscribe registers a push subscription on the Security channel. New matching
// events signal an auto-reset event object, which a goroutine waits on and then
// drains via EvtNext. Returns an error so the caller can fall back to polling.
func (c *WindowsAuthCollector) subscribe(ctx context.Context, out chan<- collector.AuthEvent) error {
	signalEvent, err := winsys.CreateEvent(nil, 0, 0, nil) // auto-reset, non-signaled
	if err != nil {
		return fmt.Errorf("CreateEvent: %w", err)
	}

	channelPtr, err := winsys.UTF16PtrFromString("Security")
	if err != nil {
		winsys.CloseHandle(signalEvent)
		return err
	}
	queryPtr, err := winsys.UTF16PtrFromString(buildAuthSubscribeQuery())
	if err != nil {
		winsys.CloseHandle(signalEvent)
		return err
	}

	hSub, _, callErr := procEvtSubscribe.Call(
		0,                                   // Session: NULL (local)
		uintptr(signalEvent),                // SignalEvent
		uintptr(unsafe.Pointer(channelPtr)), // ChannelPath
		uintptr(unsafe.Pointer(queryPtr)),   // Query
		0,                                   // Bookmark
		0,                                   // Context
		0,                                   // Callback (NULL → signal mode)
		evtSubscribeToFutureEvents,          // Flags
	)
	if hSub == 0 {
		winsys.CloseHandle(signalEvent)
		return fmt.Errorf("EvtSubscribe failed: %w (管理者権限が必要です)", callErr)
	}

	go c.consumeSubscription(ctx, hSub, signalEvent, out)
	return nil
}

// consumeSubscription waits on the signal event and drains new auth events.
//
// Every failure in this loop used to be a bare `continue`/`break`, so a
// systematically failing drain was indistinguishable from an idle host: the
// subscription logged "購読します" once and then produced nothing, forever. That
// is exactly what shipped — 2026-08-05 measurement, Security log holding real
// 4625s while the server received ZERO auth events, and not one line to say why.
// T1110 cannot fire without this input, so the silence was the whole bug.
func (c *WindowsAuthCollector) consumeSubscription(ctx context.Context, hSub uintptr, signalEvent winsys.Handle, out chan<- collector.AuthEvent) {
	defer winsys.CloseHandle(signalEvent)
	defer procEvtClose.Call(hSub)

	handles := make([]uintptr, 32)
	// 累計と期間の持ち方、報告の間隔、文面の決定はすべて authReporter 側
	// (untagged) にある。ここに書くと Linux の CI から検査できない。
	reporter := newAuthReporter(authReportSubscription, time.Now())
	lastSweep := time.Now()

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		// Wait up to 1s so ctx cancellation is observed promptly.
		// WAIT_OBJECT_0 (0) = signaled; anything else (e.g. WAIT_TIMEOUT) → re-loop.
		signaled := false
		if w, _ := winsys.WaitForSingleObject(signalEvent, 1000); w == 0 {
			signaled = true
		}

		// Drain on the signal, and also on a periodic sweep. The signal event is
		// AUTO-RESET, so the wait above consumes it: if EvtNext then declines to hand
		// over the batch (ERROR_TIMEOUT — see drain), those events are stranded until
		// some *later* event re-signals, and that pass hits the same race. The sweep
		// makes the loop self-healing rather than dependent on a lucky signal.
		if signaled || time.Since(lastSweep) >= authSubscribeSweepEvery {
			lastSweep = time.Now()
			reporter.add(c.drain(ctx, hSub, handles, out))
		}

		// A subscription that is up but has handed over nothing is precisely the
		// failure mode this collector shipped with. Say so, rather than looking
		// healthy. (Rendering/parsing losses are reported whenever they occur.)
		// Per-call noise is deliberately silent (see logDrainStop): the empty-result
		// codes are indistinguishable from a healthy idle host. The alarm that
		// matters is at the OUTCOME level — a subscription that has been up for a
		// full report interval and handed over nothing at all. That is the exact
		// state this collector shipped in, and it is what must never be quiet again.
		//
		// **どの文面を出すかは buildAuthReport が決める** (untagged なので Linux の
		// CI で検査できる)。ここで分岐を書くと、文面の誤りが実機のログを人が
		// 読むまで見えない——それが 2026-10-08 に起きたことである。
		if rep := reporter.due(time.Now()); rep.Warn {
			slog.Warn(rep.Msg, rep.Attrs...)
		}
	}
}

// drain pulls every currently-available event out of the subscription and
// returns what became of them.
func (c *WindowsAuthCollector) drain(
	ctx context.Context, hSub uintptr, handles []uintptr,
	out chan<- collector.AuthEvent,
) authDrainCounts {
	var n authDrainCounts
	for {
		var returned uint32
		// EvtNext returns FALSE both for ERROR_NO_MORE_ITEMS (the batch is genuinely
		// exhausted) and for other conditions that are NOT "nothing left". The
		// original code read only the boolean and treated every FALSE as the former,
		// so a batch the signal had just announced could be abandoned — and because
		// the signal event is auto-reset and already consumed, nothing re-drained it.
		procSetLastError.Call(0)
		ret, _, callErr := procEvtNext.Call(
			hSub,
			uintptr(len(handles)),
			uintptr(unsafe.Pointer(&handles[0])),
			evtNextTimeoutMS,
			0, // flags
			uintptr(unsafe.Pointer(&returned)),
		)
		if ret == 0 {
			c.logDrainStop(callErr)
			return n
		}
		n.received += uint64(returned)
		for i := uint32(0); i < returned; i++ {
			h := handles[i]
			xmlStr, err := evtRenderXML(h)
			procEvtClose.Call(h)
			if err != nil {
				n.renderFail++
				c.logOnce("evtRender", err)
				continue
			}
			evt, err := parseAuthEvent(xmlStr)
			if err != nil {
				// **意図的な除外と実装の欠陥を同じ数字にしてはならない。**
				// 4624/4634/4672 の SYSTEM ログオンや Kerberoasting に当たらない
				// 4769 は設計どおり捨てている。それを「パース失敗」と数えていた
				// ため、読んだ側が実装の欠陥を疑った (2026-10-08, ENDPOINT-01)。
				if errors.Is(err, errAuthEventFiltered) {
					n.filtered++
					continue
				}
				// XML として壊れていた。こちらは本当の欠陥なので 1 行出す。
				n.parseFail++
				c.logOnce("parseAuthEvent", err)
				continue
			}
			select {
			case out <- evt:
				n.delivered++
			case <-ctx.Done():
				return n
			}
		}
	}
}

// logDrainStop reports why a drain ended. ERROR_NO_MORE_ITEMS is the normal exit
// and stays silent; anything else means the subscription is not delivering and
// must not look the same as an idle host.
func (c *WindowsAuthCollector) logDrainStop(callErr error) {
	errno, ok := callErr.(syscall.Errno)
	if !ok || errno == 0 {
		return
	}
	switch uintptr(errno) {
	case errorNoMoreItems, errorInvalidOperation:
		// Normal "nothing left / nothing yet" for a subscription handle.
		return
	case errorTimeout:
		// Pending-but-not-ready; the sweep re-drains.
		return
	}
	c.logOnce("evtNext", callErr)
}

// logOnce rate-limits a repeating failure to the first occurrence and then one
// every authSubscribeReportEvery, mirroring logQueryFailure's contract: a
// collector that cannot read its source must say so, without flooding the log.
func (c *WindowsAuthCollector) logOnce(stage string, err error) {
	now := time.Now()
	if last, seen := c.lastLogged[stage]; seen && now.Sub(last) < authSubscribeReportEvery {
		return
	}
	if c.lastLogged == nil {
		c.lastLogged = make(map[string]time.Time)
	}
	c.lastLogged[stage] = now
	slog.Warn("認証イベントの購読処理に失敗しました。ブルートフォース検知(T1110)の入力が欠落します",
		"段階", stage, "error", err)
}

func (c *WindowsAuthCollector) Stop() error {
	if c.cancel != nil {
		c.cancel()
	}
	return nil
}

// run is the DEFAULT collection path: etwEnabled() is opt-in via EDR_AGENT_ETW
// and ships false, so this — not the subscription — is what the fleet runs.
//
// It had no periodic report at all. Only an EvtQuery *error* said anything
// (logQueryFailure); a query that succeeded and returned nothing was
// indistinguishable from a healthy quiet host, forever. That is the exact shape
// of the 2026-07-26 incident (24 hours, zero auth events, T1110 with no input),
// and in the 2026-10-08 fleet measurement it is why ENDPOINT-02 showed no warning
// while ENDPOINT-01 did: the quiet machine was on this path, which does not speak.
func (c *WindowsAuthCollector) run(ctx context.Context, out chan<- collector.AuthEvent) {
	// Capture events from the past minute on startup, then track last-seen time.
	lastSeen := time.Now().Add(-60 * time.Second)

	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	reporter := newAuthReporter(authReportPolling, time.Now())

	// 送信済みの EventRecordID。**これが無いと同じイベントを永久に送り続ける。**
	// 窓は時刻 lastSeen のイベントを毎回ふたたび含むため (auth_dedup.go に
	// 仕組みと実測)、重複排除は窓の調整ではなく記録番号で行う。
	seen := newAuthSeen()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			pass, next, alive := c.pollOnce(ctx, lastSeen, seen, out)
			lastSeen = next
			reporter.add(pass)
			if !alive {
				return
			}
			if rep := reporter.due(time.Now()); rep.Warn {
				slog.Warn(rep.Msg, rep.Attrs...)
			}
		}
	}
}

// pollOnce runs one 10s poll. It returns what became of the events, the new
// last-seen watermark, and false if ctx was cancelled mid-delivery.
func (c *WindowsAuthCollector) pollOnce(
	ctx context.Context, lastSeen time.Time, seen *authSeen, out chan<- collector.AuthEvent,
) (authDrainCounts, time.Time, bool) {
	records, n, err := c.queryAuthEvents(lastSeen)
	if err != nil {
		// NEVER skip quietly. This used to `continue` with no log line, and a
		// malformed time predicate in the query made every poll fail — the agent
		// shipped ZERO auth events for the product's lifetime with nothing to
		// show for it, leaving T1110 brute-force detection with no input at all.
		// A collector that cannot read its source must say so.
		c.logQueryFailure(err)
		return n, lastSeen, true
	}
	c.failures = 0
	now := time.Now()
	seen.prune(now)
	for _, rec := range records {
		if rec.evt.Timestamp.After(lastSeen) {
			lastSeen = rec.evt.Timestamp
		}
		// 送ったものは二度送らない。lastSeen を進めるのは上で済ませて
		// あるので、ここで飛ばしても取りこぼしにはならない。
		//
		// **飛ばした分は duplicate に数える。** 数えないと、窓が同じイベントを
		// 掴み直しただけの端末で「取得 N / 配送 0」となり、内訳のどこにも N が
		// 出てこない——この collector の警告が読む人を誤らせていた形そのもの
		// である (auth_report.go の errAuthEventFiltered の経緯)。
		if !seen.shouldDeliver(rec.recordID, rec.hasRecordID, now) {
			n.duplicate++
			continue
		}
		select {
		case out <- rec.evt:
			n.delivered++
		case <-ctx.Done():
			return n, lastSeen, false
		}
	}
	return n, lastSeen, true
}

// authRecord は 1 件のイベントと、その Security ログ上の記録番号。
// 記録番号は重複排除にしか使わないので、サーバへ送る AuthEvent には載せない。
type authRecord struct {
	evt         collector.AuthEvent
	recordID    uint64
	hasRecordID bool
}

// queryAuthEvents reads one window out of the Security channel. The counts come
// back alongside the records: render and parse outcomes used to be dropped with a
// bare `continue`, so the polling path could not tell "nothing happened" from
// "everything was lost on the way out".
func (c *WindowsAuthCollector) queryAuthEvents(since time.Time) ([]authRecord, authDrainCounts, error) {
	var n authDrainCounts
	// Window back to `since`, plus a margin for poll jitter and clock skew.
	// Windows only supports timediff() for time filtering — see buildAuthQuery.
	query := buildAuthQuery(time.Since(since).Milliseconds() + 2000)

	channelPtr, err := winsys.UTF16PtrFromString("Security")
	if err != nil {
		return nil, n, err
	}
	queryPtr, err := winsys.UTF16PtrFromString(query)
	if err != nil {
		return nil, n, err
	}

	hQuery, _, callErr := procEvtQuery.Call(
		0,
		uintptr(unsafe.Pointer(channelPtr)),
		uintptr(unsafe.Pointer(queryPtr)),
		evtQueryChannelPath,
	)
	if hQuery == 0 {
		return nil, n, fmt.Errorf("EvtQuery failed: %w", callErr)
	}
	defer procEvtClose.Call(hQuery)

	var results []authRecord
	handles := make([]uintptr, 32)

	for {
		var returned uint32
		// Zero the thread's last error first, for the same reason drain() does:
		// otherwise logDrainStop would report whatever the previous call left.
		procSetLastError.Call(0)
		ret, _, callErr := procEvtNext.Call(
			hQuery,
			uintptr(len(handles)),
			uintptr(unsafe.Pointer(&handles[0])),
			0, // timeout: return immediately if no more events
			0, // flags: reserved
			uintptr(unsafe.Pointer(&returned)),
		)
		if ret == 0 {
			// ERROR_NO_MORE_ITEMS is the normal exit and stays silent; a real
			// failure here truncates the window, so it must not look the same.
			c.logDrainStop(callErr)
			break
		}

		n.received += uint64(returned)
		for i := uint32(0); i < returned; i++ {
			h := handles[i]
			xmlStr, err := evtRenderXML(h)
			procEvtClose.Call(h)
			if err != nil {
				n.renderFail++
				c.logOnce("evtRender", err)
				continue
			}
			evt, recordID, err := parseAuthEventRecord(xmlStr)
			if err != nil {
				// 購読側と同じ理由で、意図的な除外と実装の欠陥を同じ数字に
				// 入れてはならない (auth_parse.go の errAuthEventFiltered)。
				if errors.Is(err, errAuthEventFiltered) {
					n.filtered++
					continue
				}
				n.parseFail++
				c.logOnce("parseAuthEvent", err)
				continue
			}
			results = append(results, authRecord{
				evt: evt, recordID: recordID, hasRecordID: recordID != 0,
			})
		}
	}

	return results, n, nil
}

// evtRenderXML renders a Windows event handle as an XML string.
func evtRenderXML(hEvent uintptr) (string, error) {
	// Try with a 16 KB buffer; resize to 128 KB if needed.
	buf := make([]uint16, 8192)
	var bufUsed, propCount uint32

	ret, _, _ := procEvtRender.Call(
		0, // context: NULL for XML rendering
		hEvent,
		evtRenderEventXml,
		uintptr(uint32(len(buf)*2)), // buffer size in bytes
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&bufUsed)),
		uintptr(unsafe.Pointer(&propCount)),
	)
	if ret == 0 {
		// Resize and retry
		buf = make([]uint16, 65536)
		ret, _, err := procEvtRender.Call(
			0, hEvent, evtRenderEventXml,
			uintptr(uint32(len(buf)*2)),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&bufUsed)),
			uintptr(unsafe.Pointer(&propCount)),
		)
		if ret == 0 {
			return "", fmt.Errorf("EvtRender: %w", err)
		}
	}

	n := bufUsed / 2
	if n == 0 || n > uint32(len(buf)) {
		n = uint32(len(buf))
	}
	return winsys.UTF16ToString(buf[:n]), nil
}
