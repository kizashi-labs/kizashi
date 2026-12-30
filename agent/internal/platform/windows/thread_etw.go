//go:build windows

package windows

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/edr-platform/agent/internal/collector"
	"github.com/edr-platform/agent/internal/pidcache"
	etw "github.com/edr-platform/agent/internal/platform/windows/etw"
)

const (
	// remoteThreadSessionName is a dedicated ETW session for cross-process thread
	// creation on the Kernel-Process provider with the THREAD keyword enabled.
	remoteThreadSessionName = "EDR-Agent-RemoteThread"
	// etwThreadStartID is the Kernel-Process ThreadStart event (id 3), emitted when
	// the THREAD keyword (0x20) is enabled on the provider.
	etwThreadStartID = 3
	// ★**0x2 ではなく 0x20（2026-11-16 に実測で直した）。**
	//
	// `MatchAnyKeyword` は `(イベントの keyword & マスク) != 0` で配送を決める。
	// ThreadStart は `0x20` を持つので、マスクが `0x2` だと
	// `0x20 & 0x2 = 0` で **1 件も配送されない。** セッションは Running の
	// まま、`Buffers Written` が 0 のまま、ログにも何も出ない。
	//
	// 実測（検証端末 WIN-ENDPOINT-01、agent 稼働 4.5 日）:
	//
	//	EDR-Agent-RemoteThread   buffers_written=0        KeywordsAny=0x2
	//	EDR-Agent-ImageLoad      buffers_written=34,730   KeywordsAny=0x40
	//	EDR-Agent-Registry       buffers_written=544,843
	//	EDR-Agent-NamedPipe      buffers_written=931,994
	//
	// **ImageLoad は同じ Kernel-Process プロバイダで、OS の表にある値
	// （0x40 = IMAGE）を使っていて届いている。** 違いはキーワードだけ。
	//
	// OS 自身の定義（`logman query providers Microsoft-Windows-Kernel-Process`）:
	//
	//	0x10 PROCESS / **0x20 THREAD** / 0x40 IMAGE / 0x80 CPU_PRIORITY /
	//	0x100 OTHER_PRIORITY / 0x200 PROCESS_FREEZE / 0x400 JOB /
	//	0x800 ENABLE_PROCESS_TRACING_CALLBACKS / 0x1000 JOB_IO /
	//	0x2000 WORK_ON_BEHALF / 0x4000 JOB_SILO
	//
	// **`0x2` はこの表に無い。**
	//
	// サーバ側の実測では `create_remote_thread` が 2026-07-11〜08-02 に
	// 8,507 件届いたあと、**8-03 からゼロ**（同じ端末の image_load /
	// registry / script はその後も増えている）。7 月は PR#445 の
	// 「main より先行」版が入っていた時期で、そちらは正しい値だったと
	// 考えられるが、浅いクローンでは確かめられていない（台帳 P1-22）。
	keywordThread uint64 = 0x20 // WINEVENT_KEYWORD_THREAD
)

// ETWRemoteThreadCollector detects CreateRemoteThread-style process injection
// (T1055.012) via ETW. For a Kernel-Process ThreadStart the event-header PID is
// the CREATOR (the thread calling NtCreateThreadEx) while the payload ProcessID
// is the TARGET the thread runs in. When they differ it is emitted as a
// create_remote_thread finding, except for the initial thread a parent creates in
// a child it has just started (decideRemoteThread). The creator's location is no
// longer a gate on its own: injectors routinely run from %SystemRoot%
// (powershell, rundll32, explorer), and gating on it hid every one of them
// (debt ledger P1-22, measured 2026-11-19).
type ETWRemoteThreadCollector struct {
	cancel      context.CancelFunc
	agentID     string
	sender      collector.EventSender
	etwSession  *etw.RealTimeSession
	etwConsumer *etw.Consumer

	// deferred は、対象を引けずに判定を遅らせている対象 PID ごとの列。
	// 列がある対象へのスレッドは、後から来たものもその後ろに並べて順に判定する
	// （routeRemoteThread）。
	deferMu  sync.Mutex
	deferred map[uint32][]pendingRemoteThread
}

// pendingRemoteThread は判定を待っている 1 件。
type pendingRemoteThread struct {
	sourcePID   uint32
	sourceImage string
	at          time.Time
	// delay は待ちの長さ。staleDeadline は「記録が前の世代のまま」で待ち直してよい
	// 期限で、**この件が待ちに入った時刻から**数える（drainDeferred）。
	delay         time.Duration
	staleDeadline time.Time
}

func NewETWRemoteThreadCollector() *ETWRemoteThreadCollector {
	return &ETWRemoteThreadCollector{}
}

// Start begins ETW remote-thread monitoring. Additive sensor: default ON,
// opt-out via EDR_AGENT_ETW_SENSORS=0 (or force-on via EDR_AGENT_ETW=1); a no-op
// when opted out or if the session cannot be started (injection telemetry is
// additive, no polling fallback).
func (c *ETWRemoteThreadCollector) Start(ctx context.Context, agentID string, sender collector.EventSender) error {
	c.agentID = agentID
	c.sender = sender
	if !etwSensorsEnabled() || sender == nil {
		return nil
	}
	ctx, c.cancel = context.WithCancel(ctx)
	if err := c.startETW(ctx); err != nil {
		etwSensorFailed(sensorETWThread, err)
		return nil
	}
	slog.Info("ETWリモートスレッド監視を開始しました (Microsoft-Windows-Kernel-Process, THREAD)")
	startRemoteThreadStatsReporter(ctx)
	return nil
}

func (c *ETWRemoteThreadCollector) startETW(ctx context.Context) error {
	cons, err := c.establishETW(ctx)
	if err != nil {
		return err
	}
	goSuperviseETWSession(ctx, remoteThreadSessionName, cons, c.establishETW, c.teardownETW)
	// 届いた件数を見張る（etw_liveness.go の etwLivenessWatched）。
	registerETWLiveness(ctx, remoteThreadSessionName, sensorETWThread, etwSilentAlwaysFlowing, remoteThreadETWDelivered.Load)
	return nil
}

func (c *ETWRemoteThreadCollector) establishETW(ctx context.Context) (*etw.Consumer, error) {
	prov, err := etw.ParseProvider(kernelProcessGUID)
	if err != nil {
		return nil, fmt.Errorf("resolve kernel-process provider: %w", err)
	}
	// THREAD keyword only — we want ThreadStart (id 3), not the process/image firehose.
	prov.MatchAnyKeyword = keywordThread
	prov.EnableLevel = 0xFF

	session := etw.NewRealTimeSession(remoteThreadSessionName)
	if err := session.EnableProvider(prov); err != nil {
		_ = session.Stop()
		return nil, fmt.Errorf("enable provider: %w", err)
	}

	consumer := etw.NewRealTimeConsumer(ctx).FromSessions(session)
	consumer.EventCallback = func(e *etw.Event) error {
		remoteThreadETWDelivered.Add(1) // 捨てる前に数える
		c.handleETWEvent(e)
		return nil
	}
	if err := consumer.Start(); err != nil {
		_ = session.Stop()
		return nil, fmt.Errorf("start consumer: %w", err)
	}

	c.etwSession = session
	c.etwConsumer = consumer
	return consumer, nil
}

func (c *ETWRemoteThreadCollector) teardownETW() {
	consumer, session := c.etwConsumer, c.etwSession
	c.etwSession, c.etwConsumer = nil, nil
	if consumer != nil {
		_ = consumer.Stop()
	}
	if session != nil {
		_ = session.Stop()
	}
}

// handleETWEvent turns a Kernel-Process ThreadStart into a create_remote_thread
// finding when it looks like injection (creator ≠ target, creator user-writable).
func (c *ETWRemoteThreadCollector) handleETWEvent(e *etw.Event) {
	defer func() {
		if r := recover(); r != nil {
			slog.Warn("ETWリモートスレッド処理でパニックを回復しました", "panic", r)
		}
	}()

	if e.System.EventID != etwThreadStartID {
		return
	}
	rtThreadStart.Add(1)

	// Header PID = the process that created the thread (the injector).
	sourcePID := e.System.Execution.ProcessID
	// Payload ProcessID = the process the new thread will run in (the target).
	var targetPID uint32
	if s, ok := e.GetPropertyString("ProcessID"); ok {
		if v, err := strconv.ParseUint(s, 0, 32); err == nil {
			targetPID = uint32(v)
		}
	}
	// Not a cross-process (remote) thread, or unusable PIDs → ignore. PIDs 0/4 are
	// the kernel/System; process-start initial threads originate there too.
	// ★**相手が System（PID 4）のスレッドも捨てる（台帳 P1-22、2026-11-22）。**
	// ユーザーモードから System へスレッドは注入できない。PID 4 に作られる
	// スレッドは、ETW のセッション開始（ロガーのスレッド）などで**カーネルが**
	// 呼び出し元の代わりに作るもの。実測では、agent が起動するたびに
	// `edr-agent.exe → PID 4` が 2〜7 件ずつ出ていた（自分のセッションの数と
	// 合う）。同じ時刻に並ぶので、送信の重複に見えた。
	if targetPID == 0 || targetPID == 4 || sourcePID == 0 || sourcePID == 4 || sourcePID == targetPID {
		rtSameProcess.Add(1)
		return
	}
	rtCrossProcess.Add(1)

	// ★スレッド側も ETW のタイムスタンプで測る。プロセス側の記録と同じ基準
	// （イベントが起きた時刻）にしないと、齢ではなく 2 つの消費者の遅れの差を
	// 測ることになる。入っていなければ現在時刻に落ちる。
	at := etwEventTime(e)
	if at.IsZero() {
		at = time.Now()
	}
	sourceImage := pidToName(sourcePID)
	if sourceImage == "" {
		// ★**作った側の名前が引けなくても捨てない（台帳 P1-22、2026-11-20）。**
		// 以前はここで return していた —— 作った側が既に終わっている・開けない
		// （保護プロセス）と、**注入でも送らなかった。** 注入して即座に終わる
		// 道具はまさにこの形になる。1.4.50 の計器では 20 分に 1 件あった。
		//
		// まず ProcessStart で覚えた記録から引く（終了後も ForgetGrace の間は引ける）。
		// それでも無ければ名前なしのまま判定に回す。子の最初のスレッドかどうかは
		// PID と開始時刻で決まるので、名前が無くても見分けられる。
		//
		// ★**記録は世代を確かめて使う（PR #2051 のレビュー）。** 作った側が終わって
		// PID が再利用されると、記録は**新しい持ち主**を指しうる。Resolve は
		// 記録の開始時刻がこのイベントより後なら名前を返さない（無関係な実行体に
		// 注入を結びつけない。その名前は C:\Windows\ の門にも効くので、取り違えると
		// 捨てる側にも倒れる）。
		if img, _, _, fromCache := pidcache.Default.Resolve("", sourcePID, at); fromCache && img != "" {
			sourceImage = img
			rtSourceFromCache.Add(1)
		} else {
			rtSourceUnknown.Add(1)
		}
	}
	// ★**2 つの ETW セッションのあいだに順序の保証は無い。** スレッドの収集器は
	// manifest の Kernel-Process、プロセスの収集器は kernel logger で、別々の
	// 消費者が動く。対象の ProcessStart がまだ処理されていないと、実体も親も
	// 引けない —— 親が引けないと、子の最初のスレッドを注入と取り違える。
	// だから対象を知らないときは**一度だけ**置いてから判定する。それでも
	// 知らなければ「agent より前から動いている（lsass・explorer など）」として
	// 注入の候補に回す。取りこぼしても構わないように上限を置き、超えたら
	// 待たずにその場で判定する。
	c.routeRemoteThread(sourcePID, sourceImage, targetPID, at, remoteThreadRetryDelay)
}

// routeRemoteThread は、その場で判定するか、対象の列に並べて遅らせるかを決める。
//
// ★**同じ対象へのスレッドは、届いた順に判定する。** ClaimInitialThread は
// 「最初に判定されたもの」を子の最初のスレッドとして認めるので、順序が崩れると
// 取り違える。最初のスレッドを遅らせているあいだに ProcessStart が届き、親が
// 2 本目を注入すると、2 本目がその場で判定されて「最初」と認められ（捨てられ）、
// 遅れて判定された本物の最初のスレッドが注入として送られる —— まさに見たい
// 「一時停止で作って注入する」形を取りこぼす（PR #2010 のレビューで指摘）。
// だから対象に列があるあいだは、後から来たものも列の後ろに並べる。
func (c *ETWRemoteThreadCollector) routeRemoteThread(sourcePID uint32, sourceImage string, targetPID uint32, at time.Time, delay time.Duration) {
	p := pendingRemoteThread{sourcePID: sourcePID, sourceImage: sourceImage, at: at, delay: delay,
		staleDeadline: time.Now().Add(delay * (1 + maxStaleWaits))}
	c.deferMu.Lock()
	if q, ok := c.deferred[targetPID]; ok {
		c.deferred[targetPID] = append(q, p)
		c.deferMu.Unlock()
		rtQueuedBehind.Add(1)
		return
	}
	img, _, known := pidcache.Default.Lookup(targetPID)
	// ★記録が前の世代（at より前に終わった）なら、知らない対象と同じく待つ。
	// 待つあいだに新しい持ち主の ProcessStart が届けば、記録が上書きされる
	// （pidcache.ExitedBefore の注記。台帳 P1-22）。
	stale := known && pidcache.Default.ExitedBefore(targetPID, at)
	if (!known || !hasDirectory(img) || stale) && remoteThreadRetries.Load() < maxRemoteThreadRetries {
		if c.deferred == nil {
			c.deferred = make(map[uint32][]pendingRemoteThread)
		}
		c.deferred[targetPID] = []pendingRemoteThread{p}
		c.deferMu.Unlock()
		remoteThreadRetries.Add(1)
		rtDeferred.Add(1)
		time.AfterFunc(delay, func() {
			defer remoteThreadRetries.Add(-1)
			c.drainDeferred(targetPID)
		})
		return
	} else if !known || !hasDirectory(img) || stale {
		rtDeferCapped.Add(1) // 待つべきだったが上限で待てなかった
	}
	c.deferMu.Unlock()
	c.decideRemoteThread(sourcePID, sourceImage, targetPID, at)
}

// drainDeferred は対象の列を先頭から判定する。列は空になるまで消さないので、
// 判定の途中に届いたものも列の後ろに並び、順序が保たれる。
func (c *ETWRemoteThreadCollector) drainDeferred(targetPID uint32) {
	// inFlight は列から取り出して判定中の 1 件。panic で落ちたら、それも
	// 失った数に入れる（列に残った分だけ数えると 1 件ずつ少なく出る。
	// 列が 1 件なら 0 と出る —— PR #2037 のレビュー）。
	inFlight := false
	defer func() {
		if r := recover(); r != nil {
			c.deferMu.Lock()
			lost := uint64(len(c.deferred[targetPID]))
			if inFlight {
				lost++
			}
			rtDeferredLost.Add(lost)
			delete(c.deferred, targetPID)
			c.deferMu.Unlock()
			slog.Warn("ETWリモートスレッドの遅延判定でパニックを回復しました", "panic", r)
		}
	}()
	for {
		c.deferMu.Lock()
		q := c.deferred[targetPID]
		if len(q) == 0 {
			delete(c.deferred, targetPID)
			c.deferMu.Unlock()
			return
		}
		p := q[0]
		// ★**記録が前の世代のまま（スレッドより前に終わったプロセス）なら、送らずに
		// もう一度待つ（台帳 P1-22、2026-12-04）。** 終わったプロセスの中にスレッドは
		// 作れないので、それは「新しい持ち主の ProcessStart がまだ届いていない」だけ
		// である。12 秒に 480 本の再現では、世代の直しの後も 3〜16 件がこの形で送られ、
		// 相手（conhost）の ProcessStart の処理はスレッドの 3 秒の待ちより後だった。
		// 列の先頭のまま待つので、同じ相手への後続の順序は崩れない。
		//
		// ★**期限は件ごとの絶対時刻（PR #2232 のレビュー）。** 回数で数えると、列の
		// 後ろに並んだ件は先頭が待ち終わってから自分の分をまた最初から待つ（同時に
		// 届いた 3 件が 9・15・21 秒）。待ちに入った時刻から 9 秒を超えては待たない。
		if rem := time.Until(p.staleDeadline); rem > 0 && pidcache.Default.ExitedBefore(targetPID, p.at) {
			wait := p.delay
			if rem < wait {
				wait = rem
			}
			c.deferMu.Unlock()
			rtRedeferStale.Add(1)
			remoteThreadRetries.Add(1)
			time.AfterFunc(wait, func() {
				defer remoteThreadRetries.Add(-1)
				c.drainDeferred(targetPID)
			})
			return
		}
		c.deferred[targetPID] = q[1:]
		c.deferMu.Unlock()
		inFlight = true
		c.decideRemoteThread(p.sourcePID, p.sourceImage, targetPID, p.at)
		inFlight = false
	}
}

// initialThreadWindow は「子の最初のスレッド」とみなす、子の開始からの幅。
// 実測 (2026-11-17〜19、検証 Windows 2 台) では最初のスレッドはすべて 5 秒以内
// （1 秒未満 715 件・1〜5 秒 18 件・5 秒超 0 件）。
const initialThreadWindow = 5 * time.Second

// decideRemoteThread は、スレッドを捨てるか送るかを決めて送る。
//
// ★**以前は「作った側が C:\Windows\ の下なら捨てる」だった（台帳 P1-22）。**
// プロセスの起動のたびに出る「親が子に作る最初のスレッド」を減らすためだったが、
// powershell・rundll32・explorer・winlogon・msiexec からの**本物の注入も全部捨てて
// いた。** 2026-11-19、検証端末で起動 70 秒の powershell に別の powershell から
// CreateRemoteThread でスレッドを作ったら、1 件も届かなかった。注入を見張る
// 有効な規則 10 本のうち少なくとも 5 本（PowerShell から lsass への資格情報窃取を
// 含む）は、注入元が C:\Windows\ の下なので、どんな注入でも鳴りえなかった。
//
// いまは「子の最初のスレッド」をその形で見分けて捨てる:
//
//	Initial     親が・子の開始直後に・最初の 1 本を作った        → 捨てる
//	Unknown     親か開始時刻が分からない（走査で拾った経路）     → 以前の門で決める
//	NotInitial  それ以外。ただし子の開始直後で、作った側が
//	            C:\Windows\ の下なら捨てる（昇格のときに appinfo が親を
//	            explorer に付け替えて子を作る、など OS 自身の形）       → 他は送る
//
// ★**C:\Windows\ の門は「開始直後の子」にだけ残す。** 動き続けている
// プロセスへのスレッドは、作った側がどこにあっても送る —— 注入を見る規則は、
// まさにその形を探している。
func (c *ETWRemoteThreadCollector) decideRemoteThread(sourcePID uint32, sourceImage string, targetPID uint32, at time.Time) {
	if pidcache.Default.ExitedBefore(targetPID, at) {
		// ★待っても新しい持ち主の ProcessStart が来なかった。記録は前の世代なので、
		// 名前・齢・「最初のスレッドは数え済み」のどれも使えない（使うと、前の世代の
		// 名前を付けて「親の 2 本目」として送る —— 2026-11-23 の Go のビルドの形）。
		// 親も開始時刻も分からない対象として、Unknown と同じ扱いにする。
		rtStaleTarget.Add(1)
		if isSystemRootPath(sourceImage) {
			rtDropUnknownSystemRoot.Add(1)
			return
		}
		noteEmitShape(sourcePID, targetPID, at)
		c.emitRemoteThread(sourcePID, sourceImage, targetPID, pidToName(targetPID), 0, false)
		return
	}
	image, age, knownAge, _ := pidcache.Default.Resolve(pidToName(targetPID), targetPID, at)
	switch pidcache.Default.ClaimInitialThread(sourcePID, targetPID, at, initialThreadWindow) {
	case pidcache.Initial:
		rtDropInitial.Add(1)
		return
	case pidcache.Unknown:
		if isSystemRootPath(sourceImage) {
			rtDropUnknownSystemRoot.Add(1)
			return
		}
	case pidcache.NotInitial:
		if knownAge && age >= -initialThreadWindow && age <= initialThreadWindow && isSystemRootPath(sourceImage) {
			rtDropYoungSystemRoot.Add(1)
			return
		}
	}
	noteEmitShape(sourcePID, targetPID, at)
	c.emitRemoteThread(sourcePID, sourceImage, targetPID, image, age, knownAge)
}

// noteEmitShape は、送るスレッドの相手の記録がどの形だったかを数える（台帳 P1-22、
// 2026-12-04）。12 秒に 480 本の再現で、世代の直しの後も 16 件が送られた。
// どれも相手の PID が使い回されていたが、次のどちらかが分からなかった:
//
//	a. 子の最初のスレッドの時刻が、その子の ProcessStart の時刻より早く、
//	   1 つ前の世代を選んだ  → emit_next_gen_* の短い桶に出る
//	b. 子の ProcessStart を受け取れていない → emit_no_gen / emit_next_gen_none
//
// 送った件数（emitted）の内訳なので、本物の注入（動き続けているプロセスへの
// スレッド）は emit_next_gen_none と emit_parent_match=0 の側に入る。
func noteEmitShape(sourcePID, targetPID uint32, at time.Time) {
	found, parentMatch, next, hasNext := pidcache.Default.GenerationAt(targetPID, sourcePID, at)
	if !found {
		rtEmitNoGen.Add(1)
	}
	if parentMatch {
		rtEmitParentMatch.Add(1)
	}
	switch {
	case !hasNext:
		rtEmitNextNone.Add(1)
	case next <= time.Millisecond:
		rtEmitNextLE1ms.Add(1)
	case next <= 10*time.Millisecond:
		rtEmitNextLE10ms.Add(1)
	case next <= 100*time.Millisecond:
		rtEmitNextLE100ms.Add(1)
	default:
		rtEmitNextGT100ms.Add(1)
	}
}

// remoteThreadRetryDelay は、対象の実体が引けなかったときに置く時間。
//
// ★**1.2 秒では足りなかった（台帳 P1-22、2026-11-20 実測）。** プロセスの
// 収集器は 1 本の callback で順に補完する（ハッシュ・4688 待ち）ので、起動が
// 重なると後ろの ProcessStart が待たされる。1.4.48 の ENDPOINT-01 では、子の最初の
// スレッドから ProcessStart の処理が始まるまで中央値 245ms・最大 1.3 秒だった。
// 待つのは「対象をまだ知らない」ときだけ（agent より前から動いているものは
// 走査で知っている）なので、延ばしても注入の報告が遅れる範囲は狭い。
const remoteThreadRetryDelay = 3 * time.Second

// maxRemoteThreadRetries は同時に待てる数。注入の嵐で遅延送出が溜まらないように。
//
// ★**128 では足りなかった（台帳 P1-22、2026-12-02 実測）。** 子の最初のスレッドは、
// 別の ETW セッションの ProcessStart より**先に**届くことが多いので、ほぼすべて
// いったん待ちに回る。1.4.54（#2169 で補完を callback の外へ出した版）で 12 秒に
// 480 本の子を立ち上げると（子ごとに conhost も立つので実際は約 80 本/秒）、
// 3 秒の待ちで同時に 200 を超え、上限に当たった 307 件が待たずに判定されて、
// 子の最初のスレッドが 478 件注入として送られた。ProcessStart の処理はもう
// 遅れていなかった（#2169 が効いている）ので、詰まりは**この上限**だった。
// 待ち 1 件は時刻つきの関数 1 つと小さな構造体だけなので、数千でも軽い。
const maxRemoteThreadRetries = 4096

// maxStaleWaits は「記録が前の世代のまま」で待ち直す長さを、待ちの何回分まで許すか
// （drainDeferred）。1 件の待ちは、待ちに入った時刻から合わせて
// remoteThreadRetryDelay × (1 + maxStaleWaits) を超えない。延びるのは
// 相手の記録が終わったプロセスのものだったときだけなので、動き続けている
// プロセスへの注入の報告は遅れない。
const maxStaleWaits = 2

var remoteThreadRetries atomic.Int64

func (c *ETWRemoteThreadCollector) emitRemoteThread(sourcePID uint32, sourceImage string, targetPID uint32, targetImage string, age time.Duration, knownAge bool) {
	payload := collector.RemoteThreadPayload(
		int(sourcePID), sourceImage, int(targetPID), targetImage)
	if knownAge {
		payload = payload.WithTargetProcessAge(age)
	}
	batch := collector.BuildRemoteThreadEvent(c.agentID, payload)
	if batch == nil {
		rtBuildFailed.Add(1)
		return
	}
	if err := c.sender.SendEvents(context.Background(), batch); err != nil {
		rtSendFailed.Add(1)
		slog.Debug("[remote_thread] イベント送信失敗", "error", err)
		return
	}
	rtEmitted.Add(1)
}

func (c *ETWRemoteThreadCollector) Stop() error {
	if c.cancel != nil {
		c.cancel()
	}
	return nil
}

// リモートスレッドの判定実績（台帳 P1-22）。
//
// ★**なぜ要るのか（2026-11-20 実測）。** 1.4.49 の ENDPOINT-01 で無害な注入を 5 回
// 打ち、4 回は届いたが 1 回は届かなかった。別の ETW セッションで見ると、
// カーネルは ThreadStart を出していて、ヘッダの PID は作った側だった。
// **agent の中のどこで消えたのかを言える数字が 1 つも無かった** —— 入口の
// 3 つの return（同じプロセス・作った側の名前が引けない）と、判定の 3 つの
// return は、どれも黙って捨てていた。
//
// 読み方（1 行にまとめて出す。比で読む数字なので別々の行にしない）:
//
//	delivered      ETW から届いた件数（種別を問わない。etw_liveness と同じ）
//	thread_start   そのうち ThreadStart
//	same_process   作った側＝相手（普通のスレッド）・どちらかが PID 0/4
//	cross_process  別のプロセスへのスレッド（判定の入口）
//	source_from_cache  作った側の名前を OS から引けず、ProcessStart の記録で埋めた
//	source_unknown     それでも引けず、名前なしのまま判定に回した（**捨ててはいない**）
//	                   ★1.4.50 の `no_source` は「引けずに捨てた」で、意味が違う。
//	                   版をまたいで足し合わせないこと（だから鍵の名前を変えた）
//	deferred / queued_behind / defer_capped   待ちに回した・後ろに並べた・上限で待てなかった
//	stale_target   待っても相手の記録が前の世代（終わったプロセス）のままだった。
//	               出口ではない（この後 drop_unknown_sysroot か emitted に数える）
//	drop_initial / drop_unknown_sysroot / drop_young_sysroot   判定で捨てた理由
//	emitted / build_failed / send_failed      送った・組めなかった・送れなかった
//	deferred_lost  待ちの判定が panic で落ち、列ごと捨てた件数
//
// cross_process = drop_* + emitted + build_failed + send_failed + deferred_lost
// （待ちの途中のものを除く）。source_* は出口ではない（判定の前の補い）。**合わなければ、数えていない出口がある。**
var (
	rtThreadStart           atomic.Uint64
	rtSameProcess           atomic.Uint64
	rtCrossProcess          atomic.Uint64
	rtSourceFromCache       atomic.Uint64
	rtSourceUnknown         atomic.Uint64
	rtStaleTarget           atomic.Uint64
	rtDeferred              atomic.Uint64
	rtQueuedBehind          atomic.Uint64
	rtDeferCapped           atomic.Uint64
	rtDropInitial           atomic.Uint64
	rtDropUnknownSystemRoot atomic.Uint64
	rtDropYoungSystemRoot   atomic.Uint64
	rtEmitted               atomic.Uint64
	rtBuildFailed           atomic.Uint64
	rtSendFailed            atomic.Uint64
	rtDeferredLost          atomic.Uint64
	rtRedeferStale          atomic.Uint64
	// 送った件の相手の記録の形（noteEmitShape）。出口ではない（emitted の内訳）。
	rtEmitNoGen       atomic.Uint64
	rtEmitParentMatch atomic.Uint64
	rtEmitNextNone    atomic.Uint64
	rtEmitNextLE1ms   atomic.Uint64
	rtEmitNextLE10ms  atomic.Uint64
	rtEmitNextLE100ms atomic.Uint64
	rtEmitNextGT100ms atomic.Uint64
)

// remoteThreadStatsInterval は実績を出す間隔（ファイル実行主体の実績と同じ）。
const remoteThreadStatsInterval = 10 * time.Minute

// startRemoteThreadStatsReporter は判定実績を定期的にログへ出す。
// **数えるだけ作って読む側を書かないと意味が無い**（startFileActorStatsReporter の注記）。
func startRemoteThreadStatsReporter(ctx context.Context) {
	GoSupervised(func() {
		t := time.NewTicker(remoteThreadStatsInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				slog.Info("リモートスレッドの判定実績", remoteThreadStatsArgs()...)
				resetProcStartLagMin()
			}
		}
	})
}

// remoteThreadStatsArgs は実績行の鍵と値。試験からも読む。
func remoteThreadStatsArgs() []any {
	return []any{
		"delivered", remoteThreadETWDelivered.Load(),
		"thread_start", rtThreadStart.Load(),
		"same_process", rtSameProcess.Load(),
		"cross_process", rtCrossProcess.Load(),
		"source_from_cache", rtSourceFromCache.Load(),
		"source_unknown", rtSourceUnknown.Load(),
		"stale_target", rtStaleTarget.Load(),
		"deferred", rtDeferred.Load(),
		"queued_behind", rtQueuedBehind.Load(),
		"defer_capped", rtDeferCapped.Load(),
		"drop_initial", rtDropInitial.Load(),
		"drop_unknown_sysroot", rtDropUnknownSystemRoot.Load(),
		"drop_young_sysroot", rtDropYoungSystemRoot.Load(),
		"emitted", rtEmitted.Load(),
		"build_failed", rtBuildFailed.Load(),
		"send_failed", rtSendFailed.Load(),
		"deferred_lost", rtDeferredLost.Load(),
		// 記録が前の世代のままで待ち直した回数（drainDeferred）。出口ではない。
		"redefer_stale", rtRedeferStale.Load(),
		// emitted の内訳（noteEmitShape）。足すと emitted と同じになる（next_gen_* の 5 つ）。
		"emit_no_gen", rtEmitNoGen.Load(),
		"emit_parent_match", rtEmitParentMatch.Load(),
		"emit_next_gen_none", rtEmitNextNone.Load(),
		"emit_next_gen_le1ms", rtEmitNextLE1ms.Load(),
		"emit_next_gen_le10ms", rtEmitNextLE10ms.Load(),
		"emit_next_gen_le100ms", rtEmitNextLE100ms.Load(),
		"emit_next_gen_gt100ms", rtEmitNextGT100ms.Load(),
		// プロセスの補完の列が溢れ、補完せずに送った件数・捨てた件数（process_etw.go、案 A）。
		// 増えるなら、補完が追いつかないほど起動が続いている。
		"proc_enrich_overflow", procEnrichOverflow.Load(),
		"proc_enrich_dropped", procEnrichDropped.Load(),
		// ProcessStart の ImageFileName が空だった件数（process_etw.go）。
		"proc_start_no_image", procStartNoImage.Load(),
		// ProcessStart を処理した時刻が、その ETW の時刻より 1 秒・3 秒を超えて遅れた件数。
		"proc_start_lag_gt1s", procStartLagGT1s.Load(),
		"proc_start_lag_gt3s", procStartLagGT3s.Load(),
		// この区切りの「処理した壁時計 − ETW の時刻」の最小値。負なら ETW の時計が進んでいる。
		// 測っていなければ "none"（0 と書くと「ずれ 0」と読める）。
		"proc_start_lag_min_ms", procStartLagMinArg(),
	}
}

// hasDirectory は、名前がディレクトリまで含むか（素の basename でないか）。
//
// ★**basename しか知らない対象は、知らない対象と同じく待つ（PR #2028 のレビュー）。**
// プロセスの収集器は補完の前にカーネルの名前で覚える（台帳 P1-22）が、その名前は
// 素の basename のことがある。補完の途中に届いた注入をその場で送ると
// `target_image: "notepad.exe"` になり、`TargetImage|endswith: '\notepad.exe'`
// の規則（Process Hollowing など）に当たらない。送った後で記録を直しても戻らない。
func hasDirectory(image string) bool {
	return strings.ContainsAny(image, `\/`)
}

// isSystemRootPath reports whether an image path lives under the Windows
// directory (case-insensitive), i.e. a normal system component.
func isSystemRootPath(p string) bool {
	return strings.Contains(strings.ToLower(p), `\windows\`)
}

// remoteThreadETWDelivered はこのセッションに届いた ETW イベントの累計（絞り込みの前）。
var remoteThreadETWDelivered atomic.Uint64

// procStartLagMinArg は判定実績の行に出す値。測っていない区切りは "none"。
func procStartLagMinArg() any {
	if v, ok := procStartLagMin(); ok {
		return v
	}
	return "none"
}
