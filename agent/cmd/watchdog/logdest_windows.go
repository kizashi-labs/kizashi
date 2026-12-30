//go:build windows

package main

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
)

// eventLogSource は Windows イベントログ（アプリケーション）で名乗る名前。
// **サービス名と同じにします。** 運用者が `sc qc` で見る名前と、イベント
// ビューアで絞り込む名前が違うと、探せません。
const eventLogSource = serviceName

// logSetupEventID はイベントログ上の識別子。**運用者が絞り込めるように
// 固定します。** 中身は「どのファイルに書いているか」だけです。
const logSetupEventID = 1000

// announceLogSetup says, outside the log file, where the log is going.
//
// ## なぜログの外に出すのか
//
// 2026-09-16、検証端末で `watchdog.log` が 0 バイトのままという状態を
// 追えませんでした。**ウォッチドッグが自分の書き先を名乗る唯一の行が、
// その書き先のファイルの中にあった**からです。読むファイルを間違えている
// 運用者には、原理的に届きません。
//
// サービスとして動いているときは stdout も stderr も捨てられるので、
// 残る経路は Windows イベントログだけです。`eventlog.Open` は未登録の
// ソースでも成功し（RegisterEventSource）、メッセージ本文はイベント
// ビューアに出ます。登録できる権限があるなら `InstallAsEventCreate` で
// 説明も整えますが、**失敗しても諦めません** —— 説明が欠けたイベントの方が、
// 何も無いよりはるかにましです。
//
//	Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='EDRWatchdog'}
func announceLogSetup(msg string) {
	// 対話実行ではこれが読まれます。サービス実行では捨てられます。
	fmt.Fprintln(os.Stderr, "[watchdog] "+msg)

	if ok, err := svc.IsWindowsService(); err != nil || !ok {
		return
	}

	// **登録は best-effort。** 既に登録済みなら ALREADY_EXISTS が返るだけで、
	// どちらでも次へ進みます。
	_ = eventlog.InstallAsEventCreate(eventLogSource,
		eventlog.Info|eventlog.Warning|eventlog.Error)

	el, err := eventlog.Open(eventLogSource)
	if err != nil {
		return
	}
	defer el.Close()
	_ = el.Info(logSetupEventID, msg)
}
