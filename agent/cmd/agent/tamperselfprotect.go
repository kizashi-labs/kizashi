package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/edr-platform/agent/internal/collector"
	"github.com/edr-platform/agent/internal/integrity"
	"github.com/edr-platform/agent/internal/tamper"
	"github.com/edr-platform/agent/internal/wdrevive"
)

// runTamperSelfProtect delivers the self-protection findings that need no kernel
// support, and is therefore the only tamper path that runs in shipping builds.
//
// The kernel paths (runTamperService — Linux eBPF LSM task_kill, the Windows
// prevention driver) can actually *deny* a kill, but they sit behind the
// `prevention` build tag and are not in the binaries CI publishes. Everything
// here is observation only: it cannot stop an administrator from killing the
// agent, but it makes sure the attempt is not silent, which is the part that was
// missing entirely.
//
// Three sources feed it:
//
//   - The watchdog's spool, holding deaths observed while no agent was running to
//     report them.
//   - Periodic integrity checks of the agent binary and config against an
//     in-memory baseline.
//   - Liveness of the supervising watchdog.
//
// startupErr carries the result of the start-up integrity check, which runs
// before the transport exists and so cannot report itself.
//
// Blocks until ctx is cancelled.
func runTamperSelfProtect(ctx context.Context, sender collector.EventSender, agentID, configPath string, startupErr error) {
	dataDir := filepath.Dir(configPath)
	send := tamperSender(ctx, sender, agentID, dataDir)

	reportStartupIntegrity(send, startupErr)
	drainTamperSpool(dataDir, send)

	wdPID := tamper.WatchdogPIDFromEnv()

	// **監督者を起こし直す側を先に立てる。**
	//
	// 改ざん監視は 5 分周期なので、監督者が落とされてから気づくまで最大 5 分
	// かかる。その間に SCM が起こし直せば何も残らず、起こし直せなければ端末は
	// 監督されないまま放置される (#1233 / #1234)。こちらはハンドル待ちなので
	// **落とされた瞬間**に動き、所見も自分で出す。
	go runWatchdogReviver(ctx, wdPID, send)

	mon := tamper.NewMonitor(send)
	if exe, err := os.Executable(); err == nil {
		mon.WatchBinary(exe)
	} else {
		slog.Warn("[tamper] 自身の実行ファイルパスを解決できず、バイナリ改ざんを監視できません", "error", err)
	}
	mon.WatchConfig(configPath)
	mon.WatchWatchdog(wdPID)
	mon.Run(ctx)
}

// runWatchdogReviver puts the supervising watchdog back when it is killed, and
// reports the death either way.
//
// **所見は `tamper.TypeWatchdogMissing` のまま出す。** サーバ側の検知
// (`EDR Watchdog Missing`) は tamper_type で引っかけているので、新しい型を
// 足すとルールとダッシュボードの両方を直すまで**何も上がらなくなる**。
// 起こし直したかどうかは reason に載せる —— 分類ではなく事情だからである。
func runWatchdogReviver(ctx context.Context, wdPID int, send func(tamper.Payload)) {
	r := wdrevive.New(wdPID, watchdogReporter(send))
	r.Run(ctx)
}

// watchdogReporter builds the reviver's reporting callback.
//
// **送るだけでよい。** 以前はここで `tamper.Append` によりディスクへも置いて
// いたが、取り消した。
//
// 置いた理由は「繰り返し落とされると所見が 1 件しか届かない」という実測で、
// 送信経路のリングバッファがメモリ上にあると読んでいた。**それは誤りだった。**
// `transport.RingBuffer` はディスク上のセグメントで（AES-256-GCM で暗号化）、
// 再接続時に排出される。未接続でもプロセスの死を越えて届く。
//
// 実際には 3 件とも `events_raw` に届いていた。アラートが 1 件だったのは、
// サーバの AlertPipeline が「同じルール・同じエージェントは 5 分以内なら畳む」
// からで (`foldsRepeats` 参照)、エージェント側に欠落は無かった (#1252)。
// ディスクへの二重書きは**所見を 2 件ずつにしただけ**だった。
//
// 教訓: **アラートの件数を「届いた件数」と読まない。** 送信を疑う前に、
// サーバの生イベント (`events_raw`。`events` ビューはテナントで絞るので
// psql からは空に見える) を数えること。
func watchdogReporter(send func(tamper.Payload)) func(int, string) {
	return func(target int, detail string) {
		// **enforced は常に false。**
		//
		// この欄の意味は「観測したが**拒否できなかった**」であって、
		// 起こし直したかどうかではない。復帰を enforced=true として出すと、
		// 画面上は「阻止済み」に見え、**監督者が現に一度落とされた事実が
		// 消える**。復帰したかは reason に書く。
		send(tamper.New(tamper.TypeWatchdogMissing, tamper.ComponentWatchdog, false).
			WithTarget(target).
			WithReason(detail))
	}
}

// tamperSender returns a reporter that ships one finding to the server.
//
// GRPCClient.SendEvents already falls back to the offline ring buffer when the
// stream is down, so a disconnected agent does not lose findings and this does
// not need its own retry. An error here means even that buffering failed, and the
// finding goes back to the watchdog spool so the next start can try again —
// losing the record of an attempt to disable the agent is the one outcome worth
// extra code to avoid.
func tamperSender(ctx context.Context, sender collector.EventSender, agentID, dataDir string) func(tamper.Payload) {
	return func(p tamper.Payload) {
		batch := collector.BuildTamperEvent(agentID, p)
		if batch == nil {
			return // BuildTamperEvent already logged the serialise failure
		}
		if err := sender.SendEvents(ctx, batch); err != nil {
			slog.Warn("[tamper] 改ざん所見の送信に失敗しました。スプールへ退避します",
				"type", p.TamperType, "error", err)
			if err := tamper.Append(dataDir, p); err != nil {
				slog.Error("[tamper] スプールへの退避にも失敗しました。この所見は失われます",
					"type", p.TamperType, "error", err)
			}
			return
		}
		slog.Warn("[tamper] 改ざんの疑いを検知しサーバへ報告しました",
			"type", p.TamperType,
			"component", p.Component,
			"reason", p.Reason,
		)
	}
}

// reportStartupIntegrity turns a failed start-up integrity check into a finding.
//
// Only a hash mismatch is reported as tampering. The check's other failure modes
// — the executable path cannot be resolved, the stored hash cannot be read — mean
// the check could not run, not that it failed. Reporting those as "the binary was
// modified" would put an unfalsifiable alert in front of an analyst, and the
// second time it happened they would learn to ignore the rule.
func reportStartupIntegrity(send func(tamper.Payload), err error) {
	if err == nil {
		return
	}
	if !errors.Is(err, integrity.ErrTampered) {
		slog.Warn("[tamper] 起動時の整合性チェックを実行できませんでした（改ざんの有無は判定不能）", "error", err)
		return
	}
	exe, exeErr := os.Executable()
	if exeErr != nil {
		exe = ""
	}
	send(tamper.New(tamper.TypeBinaryModified, tamper.ComponentBinary, false).
		WithPath(exe).
		WithReason("起動時の整合性チェックで、保存されたハッシュとエージェントバイナリが一致しませんでした"))
}

// drainTamperSpool ships whatever the watchdog recorded while the agent was down.
func drainTamperSpool(dataDir string, send func(tamper.Payload)) {
	found, skipped, err := tamper.Drain(dataDir)
	if err != nil {
		slog.Warn("[tamper] スプールの取り出しに失敗しました", "error", err)
	}
	if skipped > 0 {
		// Surfaced rather than swallowed: a spool full of unparseable lines looks
		// exactly like a spool with nothing in it, and the two mean opposite things.
		slog.Warn("[tamper] スプールに解釈できない行がありました", "skipped", skipped)
	}
	for _, p := range found {
		send(p)
	}
	if len(found) > 0 {
		slog.Info("[tamper] ウォッチドッグが記録した所見を送信しました", "count", len(found))
	}
}
