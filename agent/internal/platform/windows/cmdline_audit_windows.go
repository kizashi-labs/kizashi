//go:build windows

package windows

import (
	"context"
	"fmt"
	"log/slog"
	"time"
	"unsafe"

	winsys "golang.org/x/sys/windows"

	"github.com/edr-platform/agent/internal/collector"
)

// 4688（プロセスの作成）を Security ログから購読し、コマンドラインの全文を
// collector.CmdlineAudit に覚える。ETW の開始イベントが 512 文字で切れていて、
// PEB も読めない（もう終わった）ときに、ETW 側がここから補う（process_etw.go）。
//
// 監査ポリシー（プロセス作成の監査・コマンドラインを含める）が無効な端末では、
// 購読は成功しても 1 件も届かない。そのときは CmdlineAudit.Active() が false の
// ままなので、ETW 側は待たずに 512 文字のまま送る（従来どおり）。
// **エージェントは監査ポリシーを変えない。**

// cmdlineAudit はこの端末の 4688 の記録。ETW のプロセス収集が読む。
var cmdlineAudit = collector.NewCmdlineAudit()

const cmdlineAuditQuery = "*[System[(EventID=4688)]]"

// cmdlineAuditWait — 切れた開始イベントで 4688 を待つ上限。ETW の処理をこの間止めるので短く。
const cmdlineAuditWait = 500 * time.Millisecond

// startCmdlineAudit は 4688 の購読を始める。失敗しても ETW の収集は続ける（補えないだけ）。
func startCmdlineAudit(ctx context.Context) {
	hSub, signalEvent, err := subscribeCmdlineAudit()
	if err == nil {
		slog.Info("4688（プロセス作成の監査）を購読します。監査ポリシーが無効なら届きません（その場合は従来どおり ETW の 512 文字）")
		go drainCmdlineAudit(ctx, hSub, signalEvent)
		return
	}
	slog.Warn("4688 の購読を始められません（コマンドラインの全文補完は無効）", "error", err)
}

// subscribeCmdlineAudit は Security チャネルの 4688 を購読し、購読と通知のハンドルを返す。
func subscribeCmdlineAudit() (uintptr, winsys.Handle, error) {
	signalEvent, err := winsys.CreateEvent(nil, 0, 0, nil)
	if err != nil {
		return 0, 0, fmt.Errorf("CreateEvent: %w", err)
	}
	channelPtr, _ := winsys.UTF16PtrFromString("Security")
	queryPtr, _ := winsys.UTF16PtrFromString(cmdlineAuditQuery)
	hSub, _, callErr := procEvtSubscribe.Call(
		0, uintptr(signalEvent),
		uintptr(unsafe.Pointer(channelPtr)), uintptr(unsafe.Pointer(queryPtr)),
		0, 0, 0, evtSubscribeToFutureEvents,
	)
	if hSub == 0 {
		winsys.CloseHandle(signalEvent)
		return 0, 0, fmt.Errorf("EvtSubscribe: %w", callErr)
	}
	return hSub, signalEvent, nil
}

func drainCmdlineAudit(ctx context.Context, hSub uintptr, signalEvent winsys.Handle) {
	defer winsys.CloseHandle(signalEvent)
	defer procEvtClose.Call(hSub)
	handles := make([]uintptr, 64)
	var seen, used uint64
	lastReport := time.Now()
	for ctx.Err() == nil {
		// 1 秒ごとに起きる（ctx の取り消しを見るため）。
		_, _ = winsys.WaitForSingleObject(signalEvent, 1000)
		for {
			var returned uint32
			ret, _, _ := procEvtNext.Call(hSub, uintptr(len(handles)), uintptr(unsafe.Pointer(&handles[0])),
				evtNextTimeoutMS, 0, uintptr(unsafe.Pointer(&returned)))
			if ret == 0 || returned == 0 {
				break
			}
			for i := uint32(0); i < returned; i++ {
				xmlStr, rerr := evtRenderXML(handles[i])
				procEvtClose.Call(handles[i])
				seen++
				if pid, cmd, sid, ok := collector.ParseProcessCreation4688Detail(xmlStr); rerr == nil && ok {
					cmdlineAudit.PutWithSID(pid, cmd, sid)
					used++
				}
			}
		}
		// 届いているのに 1 件も使えていない（CommandLine が空＝「コマンドラインを含める」が無効）
		// のは設定の片手落ちなので、1 時間に 1 回だけ言う。
		if time.Since(lastReport) >= time.Hour {
			if seen > 0 && used == 0 {
				slog.Warn("4688 は届いていますがコマンドラインが含まれていません。" +
					"「プロセス作成イベントにコマンドラインを含める」を有効にしないと全文は補えません")
			}
			seen, used, lastReport = 0, 0, time.Now()
		}
	}
}
