package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// インストーラがサービスとして登録するバイナリは、SCM に名乗れること。
//
// **名乗らないプロセスをサービスとして登録すると、起動しません。**
// SCM は「自分はサービスだ」という応答を待ち、来なければ起動失敗と見なして
// プロセスを終了させます。バイナリ自体は正常でも（`--help` は動く）、
// サービスとしては一度も立ち上がれません。
//
// 2026-08-31、検証端末で実際に確認しました。install.ps1 は watchdog を
//
//	New-Service -Name EDRWatchdog -BinaryPathName "…\edr-watchdog.exe --agent …"
//
// として登録しますが、watchdog には svc.Run がありませんでした。ImagePath を
// watchdog に向けるとサービスは STOPPED のまま。**エージェントを監督する
// 役目のプロセスが、サービスとしては動けない状態でした。**
//
// その端末が動いていたのは、古いインストーラが agent を直接サービス登録して
// いたからで、「watchdog を挟む」という設計はそこだけ成立していませんでした。
//
// **この検査はソースを読みます。** ビルドタグで分かれた実装は、Linux で
// テストを走らせると存在すら見えないので、コンパイル対象かどうかではなく
// ファイルの中身で確かめます。
func TestWatchdogRegistersWithWindowsSCM(t *testing.T) {
	src := mustReadSource(t, "service_windows.go")

	for _, want := range []struct{ token, why string }{
		{"svc.IsWindowsService", "サービスとして起動されたかを判定する必要があります"},
		{"svc.Run", "SCM に名乗らないと、SCM は起動失敗と見なしてプロセスを落とします"},
		{`"EDRWatchdog"`, "install.ps1 が登録するサービス名と一致していなければ、SCM は接続を拒みます"},
		{"svc.AcceptStop", "停止要求を受け付けないと、サービスの停止が強制終了になります"},
	} {
		if !strings.Contains(src, want.token) {
			t.Errorf("service_windows.go に %s がありません。%s", want.token, want.why)
		}
	}
}

// main が登録関数を呼んでいること。
//
// **実装があっても呼ばれなければ同じです。** ファイルを置いただけで安心
// しないよう、呼び出しの有無を別に見ます。
func TestWatchdogMainCallsServiceRegistration(t *testing.T) {
	src := mustReadSource(t, "main.go")
	if !strings.Contains(src, "startWindowsServiceIfNeeded(") {
		t.Error("main.go が startWindowsServiceIfNeeded を呼んでいません。" +
			"**実装があっても呼ばれなければサービスとして起動しません**")
	}
	// 監督ループより前であること。SCM は起動報告を待たされると諦めます。
	call := strings.Index(src, "startWindowsServiceIfNeeded(")
	sup := strings.Index(src, "runSupervisor(")
	if call < 0 || sup < 0 {
		t.Fatal("呼び出しか runSupervisor が見つかりません。走査が届いていません")
	}
	if call > sup {
		t.Error("startWindowsServiceIfNeeded が runSupervisor より後にあります。" +
			"**SCM への報告が遅れると起動失敗と見なされます**")
	}
}

// install.ps1 が登録するサービス名と、コードが名乗る名前が一致すること。
//
// 片方だけ変えても、どちらのファイルも単体では正しく見えます。
func TestServiceNameMatchesInstaller(t *testing.T) {
	code := mustReadSource(t, "service_windows.go")

	ps1 := filepath.Join("..", "..", "..", "deploy", "install", "install.ps1")
	b, err := os.ReadFile(ps1)
	if err != nil {
		t.Skipf("install.ps1 を読めません: %v", err)
	}
	if !strings.Contains(string(b), "'EDRWatchdog'") {
		t.Errorf("install.ps1 が EDRWatchdog を登録していません。"+
			"コード側は %q を名乗ります —— 名前がずれると SCM は接続を拒みます", "EDRWatchdog")
	}
	if !strings.Contains(code, `"EDRWatchdog"`) {
		t.Error("コードが EDRWatchdog を名乗っていません")
	}
}

func mustReadSource(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("%s を読めません: %v", name, err)
	}
	return string(b)
}

// ─── Windows の自己更新の結線 ────────────────────────────────────────
//
// **ソースを読む検査。** ビルドタグで分かれた実装は Linux で走らせると
// 存在すら見えないので、コンパイル対象かどうかではなくファイルの中身で確かめる
// （このファイルの他の検査と同じ理由）。
//
// 実測の裏付けは設計メモ §9-B（2026-09-09、Windows 11 の使い捨てサービス）。

// 起こし直しの経路が揃っていること。
func TestWindowsSelfUpdateRestartPathIsWired(t *testing.T) {
	svcSrc := mustReadSource(t, "service_windows.go")
	for _, want := range []struct{ token, why string }{
		{"SetRecoveryActionsOnNonCrashFailures",
			"このフラグが無いと、エラー終了を申告しても SCM は復旧を走らせません（既定は FALSE）"},
		{"RecoveryActionsOnNonCrashFailures()",
			"立てたつもりで進まないよう、**読み直して**確かめる必要があります"},
		{"restartConfigVerified.Store(true)",
			"確かめられたときだけ、自分から終了してよいと記録します"},
		{"selfUpdateExitCode",
			"0 で返すと SCM は正常停止と見なし、起こし直しません"},
		{"selfExitCh",
			"据えたことを Execute へ伝える経路がないと、エラー終了を申告できません"},
	} {
		if !strings.Contains(svcSrc, want.token) {
			t.Errorf("service_windows.go に %s がありません。%s", want.token, want.why)
		}
	}

	restartSrc := mustReadSource(t, "restartself_windows.go")
	for _, want := range []struct{ token, why string }{
		{"runningAsService.Load()",
			"対話実行で自分から終了すると、起こし直す者がいないまま端末が無防備になります"},
		{"restartConfigVerified.Load()",
			"復旧設定が未確認のまま終了すると、サービスは STOPPED のままになります"},
		{"requestServiceRestart()", "エラー終了の申告を起動する呼び出しです"},
	} {
		if !strings.Contains(restartSrc, want.token) {
			t.Errorf("restartself_windows.go に %s がありません。%s", want.token, want.why)
		}
	}
}

// install.ps1 も同じフラグを立てていること。
//
// ウォッチドッグ自身が起動時に立て直すので**必須ではない**が、新規インストール時
// から効いている方がよい。片方だけ変えても、どちらのファイルも単体では正しく見える。
func TestInstallerSetsNonCrashRecoveryFlag(t *testing.T) {
	ps1 := filepath.Join("..", "..", "..", "deploy", "install", "install.ps1")
	b, err := os.ReadFile(ps1)
	if err != nil {
		t.Skipf("install.ps1 を読めません: %v", err)
	}
	if !strings.Contains(string(b), "failureflag") {
		t.Error("install.ps1 が failureflag を設定していません。" +
			"**このフラグが無いと、自己更新でエラー終了したサービスは起こし直されません**")
	}
}
