package main

// watchdogupdate.go — ウォッチドッグの状態と、据え付けの失敗をサーバへ届ける。
//
// **ウォッチドッグはサーバへ何かを送れない。** gRPC 接続を持っているのは、
// ウォッチドッグが監督している側（このプロセス）である。改ざん所見がスプール
// 経由で運ばれているのと同じ事情だが、**そちらへ相乗りはさせない** ——
// tamper の型名は検知ルールが選択する語彙で、更新の失敗を混ぜるとルール側の
// 意味が濁る。
//
// ## ここが無かった間に起きていたこと
//
// 据え付けの失敗は端末のログにしか出ず、**サーバからは「更新に失敗している
// 端末が何台あるか」を数えられなかった**。#1076 で踏んだ型そのもの ——
// あのとき端末は 33 秒周期で更新を繰り返していたが、サーバから見えるのは
// 「更新を提示している」ことだけだった。
//
// ## 送る順序が効く
//
// **送れたときだけ記録を消す。** 送る前に消すと、サーバが受け取れなかった失敗が
// どこにも残らない —— この経路が塞ごうとしている穴そのものになる。
// 送れなければ記録は残り、次の周期でまた試みる。

import (
	"context"
	"log/slog"
	"os"

	"github.com/edr-platform/agent/internal/updater"
	"github.com/edr-platform/agent/internal/wdupdate"
)

// reportWatchdogStatus はウォッチドッグの状態（版・ダイジェスト・直近の失敗）を
// サーバへ送り、送れたら失敗の記録を片付ける。
//
// 監督者が場所を教えてこない場合（自己更新に対応していない古いウォッチドッグ、
// または未対応 OS）は**何もしない**。更新できない端末から「異常なし」を送ると、
// 対応済みの端末と見分けがつかなくなる —— サーバ側はそれを silent として
// 別に数える。
func reportWatchdogStatus(ctx context.Context, upd *updater.Updater, dataDir string) {
	watchdogPath := os.Getenv(wdupdate.PathEnv)
	if watchdogPath == "" {
		return
	}

	failure, err := updater.ReadWatchdogFailure(dataDir)
	if err != nil {
		slog.Warn("[updater] ウォッチドッグ更新の失敗記録を読めませんでした", "error", err)
	}
	if failure != nil {
		// **ログにも残す。** サーバへ届く前に端末側で見たい場面がある
		// （ネットワークが落ちている端末の切り分けなど）。
		slog.Error("[updater] ウォッチドッグの更新に失敗しています",
			"reason", failure.Error, "sha256", failure.ErrorSHA256, "at", failure.ErrorAt)
	}

	if err := upd.ReportWatchdogStatus(ctx, watchdogPath, os.Getenv(wdupdate.VersionEnv), failure); err != nil {
		slog.Warn("[updater] ウォッチドッグ状態をサーバへ報告できませんでした（記録は残します）",
			"error", err)
		return
	}
	if failure != nil {
		updater.ClearWatchdogFailure(dataDir)
		slog.Info("[updater] ウォッチドッグ更新の失敗をサーバへ報告しました")
	}
}
