//go:build windows

package main

import (
	"strings"
	"testing"
)

// ─── Windows の自己更新まわり ────────────────────────────────────────
//
// **実際の SCM の挙動は 2026-09-09 に使い捨てサービスで実測した**（設計メモ §9-B）。
// ここで固定するのは「実測して分かった前提が崩れたときに気づける」部分:
// 起こし直してもらえないと分かっているときに、自分から終了しないこと。
//
// CI にはこれを走らせる Windows ジョブがある（ci.yml の "Windows platform tests"）。

// **対話実行では自分から終了しない。**
//
// SCM の外で終了すると、起こし直す者がいない。据えたバイナリはディスクに載って
// いるが、走っているものは無くなる —— 端末からウォッチドッグもエージェントも
// 消える。
func TestRestartSelfRefusesOutsideTheServiceControlManager(t *testing.T) {
	runningAsService.Store(false)
	restartConfigVerified.Store(true)
	t.Cleanup(func() { runningAsService.Store(false); restartConfigVerified.Store(false) })

	err := restartSelf(`C:\ProgramData\EDRAgent\edr-watchdog.exe`)
	if err == nil {
		t.Fatal("対話実行なのに自分から終了しようとしています")
	}
	if !strings.Contains(err.Error(), "サービス") {
		t.Errorf("理由が分かる文言になっていません: %v", err)
	}
}

// **復旧設定を確かめられていないときも、自分から終了しない。**
//
// フラグ (FAILURE_ACTIONS_ON_NONCRASH_FAILURES) が立っていない端末で
// エラー終了を申告すると、**SCM は復旧を走らせず STOPPED のまま**になる
// （既定は FALSE。2026-09-09 に実測）。据えたことより、起きてこないことの方が重い。
func TestRestartSelfRefusesWhenRecoveryIsNotVerified(t *testing.T) {
	runningAsService.Store(true)
	restartConfigVerified.Store(false)
	t.Cleanup(func() { runningAsService.Store(false); restartConfigVerified.Store(false) })

	err := restartSelf(`C:\ProgramData\EDRAgent\edr-watchdog.exe`)
	if err == nil {
		t.Fatal("復旧設定が未確認なのに自分から終了しようとしています")
	}
	if !strings.Contains(err.Error(), "復旧") {
		t.Errorf("理由が分かる文言になっていません: %v", err)
	}
}

// 自己更新の終了コードが 0 でないこと。
//
// **0 は「正常に停止した」で、復旧アクションは走らない**（実測）。
// ここが 0 に戻ると、更新した端末が二度と起きてこない。
func TestSelfUpdateExitCodeIsNotSuccess(t *testing.T) {
	if selfUpdateExitCode == 0 {
		t.Fatal("自己更新の終了コードが 0 です。SCM は正常停止と見なし、起こし直しません")
	}
}

// SCM へ名乗る名前が install.ps1 と一致していること（取り違えると接続を拒まれる）。
func TestServiceNameConstMatchesInstaller(t *testing.T) {
	if serviceName != "EDRWatchdog" {
		t.Fatalf("サービス名が install.ps1 と違います: %q", serviceName)
	}
}
