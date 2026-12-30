package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/edr-platform/agent/internal/wdupdate"
)

// ─── 検査の足場 ───────────────────────────────────────────────────────
//
// applySelfUpdate は os.Executable() を「自分」と見なして入れ替える。素のまま
// 呼ぶと **go test のバイナリを入れ替えにかかる**ので、差し替える。

func stageWatchdog(t *testing.T, dataDir, selfPath, content string) (stagedPath, digest string) {
	t.Helper()
	stagedPath = filepath.Join(dataDir, wdupdate.StagedName())
	if err := os.WriteFile(stagedPath, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	digest, err := wdupdate.FileSHA256(stagedPath)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(wdupdate.Marker{
		NewBinary: stagedPath, SHA256: digest, Version: "1.4.13", StagedAt: "2026-09-09T00:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wdupdate.MarkerPath(dataDir), b, 0o644); err != nil {
		t.Fatal(err)
	}
	return stagedPath, digest
}

// fakeSelf は「走っているウォッチドッグの実体」を temp に作り、
// selfExecutable をそこへ向ける。
func fakeSelf(t *testing.T, content string) string {
	t.Helper()
	binDir := t.TempDir()
	name := "edr-watchdog"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	selfPath := filepath.Join(binDir, name)
	if err := os.WriteFile(selfPath, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	prev := selfExecutable
	selfExecutable = func() (string, error) { return selfPath, nil }
	t.Cleanup(func() { selfExecutable = prev })
	return selfPath
}

// allowSelfUpdate は OS の可否ゲートを開ける。**据え付けの手順は OS を問わず
// 同じ**なので、Windows で走らせても中身を検査できるようにする（この機は
// Windows で、開けないと以下の検査は全部「未実装なので何もしない」を確かめる
// だけのものになる）。可否ゲート自体は TestSelfUpdateGateMatchesThePlatform で見る。
func allowSelfUpdate(t *testing.T) {
	t.Helper()
	prev := selfUpdateAllowed
	selfUpdateAllowed = func() (bool, string) { return true, "" }
	t.Cleanup(func() { selfUpdateAllowed = prev })
}

// stubSelftest は自己検査の結果を固定する。実際に子プロセスを起こす経路は
// TestSelftestRejects… で別に見る。
func stubSelftest(t *testing.T, err error) {
	t.Helper()
	prev := selftestRunner
	selftestRunner = func(string) error { return err }
	t.Cleanup(func() { selftestRunner = prev })
}

func failureRecord(t *testing.T, dataDir string) (selfUpdateFailure, bool) {
	t.Helper()
	b, err := os.ReadFile(wdupdate.FailedPath(dataDir))
	if os.IsNotExist(err) {
		return selfUpdateFailure{}, false
	}
	if err != nil {
		t.Fatal(err)
	}
	var f selfUpdateFailure
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatalf("失敗記録を解釈できません: %v", err)
	}
	return f, true
}

// ─── 本体 ─────────────────────────────────────────────────────────────

// **PR #1076 が自分自身を配れなかったこと**を塞ぐ検査。
//
// マニフェストには edr-watchdog-* が載っていて署名対象にもなっているのに、
// 端末側に引く実装が無かった。ここでは据え付け側 —— ウォッチドッグが自分の
// 実体を入れ替えられることを見る。
func TestSelfUpdateSwapsTheRunningWatchdog(t *testing.T) {
	allowSelfUpdate(t)
	dataDir := t.TempDir()
	selfPath := fakeSelf(t, "OLD WATCHDOG")
	staged, _ := stageWatchdog(t, dataDir, selfPath, "NEW WATCHDOG")
	stubSelftest(t, nil)

	installed, err := applySelfUpdate(dataDir)
	if err != nil {
		t.Fatalf("入れ替えに失敗しました: %v", err)
	}
	if installed != selfPath {
		t.Fatalf("据えた場所が違います: got %q want %q", installed, selfPath)
	}

	got, err := os.ReadFile(selfPath)
	if err != nil {
		t.Fatalf("ウォッチドッグが消えています: %v", err)
	}
	if string(got) != "NEW WATCHDOG" {
		t.Errorf("置き換わっていません: %q", string(got))
	}
	// 退避が残っていること。**張り替えに失敗したときに戻す先**である。
	bak, err := os.ReadFile(backupBinPath(selfPath))
	if err != nil {
		t.Fatalf("退避が残っていません: %v", err)
	}
	if string(bak) != "OLD WATCHDOG" {
		t.Errorf("退避の中身が違います: %q", string(bak))
	}
	// 印・staging・試行回数が片付いていること。残ると起動のたびに据え直す。
	if _, err := os.Stat(wdupdate.MarkerPath(dataDir)); !os.IsNotExist(err) {
		t.Error("印が残っています。毎回の起動で据え直そうとします")
	}
	if _, err := os.Stat(staged); !os.IsNotExist(err) {
		t.Error("staging のバイナリが残っています")
	}
	if _, err := os.Stat(filepath.Join(dataDir, ".watchdog-update-attempts")); !os.IsNotExist(err) {
		t.Error("試行回数の記録が残っています。次の更新が 3 回で打ち切られます")
	}
}

// **staging 先と設置先が別マウントでも据えられること。**
//
// #1076 と同じ罠。あちらはエージェントの入れ替えで踏んだが、原因は
// systemd の ReadWritePaths がサービスの名前空間を分けることなので、
// **自分を据えるときも同じように EXDEV になる。** moveIntoPlace を通して
// いる限り通るはずだが、通していないと通らない —— それを固定する。
func TestSelfUpdateSurvivesCrossMountStaging(t *testing.T) {
	allowSelfUpdate(t)
	dataDir := t.TempDir()
	selfPath := fakeSelf(t, "OLD WATCHDOG")
	stageWatchdog(t, dataDir, selfPath, "NEW WATCHDOG")
	stubSelftest(t, nil)

	restore := failCrossDirRename(t)
	defer restore()

	installed, err := applySelfUpdate(dataDir)
	if err != nil {
		t.Fatalf("入れ替えに失敗しました: %v", err)
	}
	if installed != selfPath {
		t.Fatalf("据えた場所が違います: got %q want %q", installed, selfPath)
	}
	got, _ := os.ReadFile(selfPath)
	if string(got) != "NEW WATCHDOG" {
		t.Errorf("置き換わっていません: %q", string(got))
	}
}

// 据える前の検査に落ちたものは据えない。
//
// **ここが通らないと、起動しない実体を据えて再exec することになる。**
// systemd は 5 回で見放し、端末にはエージェントもウォッチドッグも残らない。
func TestSelfUpdateRefusesABinaryThatFailsItsSelftest(t *testing.T) {
	allowSelfUpdate(t)
	dataDir := t.TempDir()
	selfPath := fakeSelf(t, "OLD WATCHDOG")
	stageWatchdog(t, dataDir, selfPath, "BROKEN")
	stubSelftest(t, os.ErrInvalid)

	installed, err := applySelfUpdate(dataDir)
	if err == nil {
		t.Fatal("自己検査に落ちた実体を据えました")
	}
	if installed != "" {
		t.Errorf("据えていないのに場所を返しています: %q", installed)
	}
	got, _ := os.ReadFile(selfPath)
	if string(got) != "OLD WATCHDOG" {
		t.Errorf("動いていた実体が壊れました: %q", string(got))
	}
	if _, ok := failureRecord(t, dataDir); !ok {
		t.Error("失敗が記録されていません。据えられないことが誰にも見えません")
	}
	if _, err := os.Stat(wdupdate.MarkerPath(dataDir)); !os.IsNotExist(err) {
		t.Error("印が残っています。毎回の起動で同じ所で転びます")
	}
}

// **取得時に検証したことは、据える瞬間の中身を保証しない。**
// 取ってきたのはエージェント、据えるのはウォッチドッグで、その間ファイルは
// ディスクに置かれたまま別プロセスの起動をまたぐ。
func TestSelfUpdateRefusesStagedBinaryThatChangedAfterStaging(t *testing.T) {
	allowSelfUpdate(t)
	dataDir := t.TempDir()
	selfPath := fakeSelf(t, "OLD WATCHDOG")
	staged, _ := stageWatchdog(t, dataDir, selfPath, "NEW WATCHDOG")
	stubSelftest(t, nil)

	// 印を書いた後で中身だけ差し替える。
	if err := os.WriteFile(staged, []byte("SOMETHING ELSE"), 0o755); err != nil {
		t.Fatal(err)
	}

	installed, err := applySelfUpdate(dataDir)
	if err == nil {
		t.Fatal("印と一致しない実体を据えました")
	}
	if installed != "" {
		t.Errorf("据えていないのに場所を返しています: %q", installed)
	}
	if !strings.Contains(err.Error(), "ダイジェスト") {
		t.Errorf("理由が分かる文言になっていません: %v", err)
	}
	got, _ := os.ReadFile(selfPath)
	if string(got) != "OLD WATCHDOG" {
		t.Errorf("動いていた実体が壊れました: %q", string(got))
	}
}

// 印が無いときは何もしない（通常経路）。
func TestSelfUpdateDoesNothingWithoutAMarker(t *testing.T) {
	dataDir := t.TempDir()
	selfPath := fakeSelf(t, "OLD WATCHDOG")

	installed, err := applySelfUpdate(dataDir)
	if err != nil || installed != "" {
		t.Fatalf("印が無いのに動きました: installed=%q err=%v", installed, err)
	}
	if got, _ := os.ReadFile(selfPath); string(got) != "OLD WATCHDOG" {
		t.Errorf("触っています: %q", string(got))
	}
}

// 張り替えに失敗したときは、ディスクも前の版へ戻すこと。
//
// **戻さないと、次に systemd/SCM が起こしたときに、検査されていない実体が
// 上がってくる。** 走っているのは古い実体なので、この巻き戻しは実行できる ——
// それがこの設計を選んだ理由そのもの。
func TestRollbackRestoresThePreviousWatchdog(t *testing.T) {
	allowSelfUpdate(t)
	dataDir := t.TempDir()
	selfPath := fakeSelf(t, "OLD WATCHDOG")
	stageWatchdog(t, dataDir, selfPath, "NEW WATCHDOG")
	stubSelftest(t, nil)

	installed, err := applySelfUpdate(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := rollbackSelfUpdate(dataDir, installed); err != nil {
		t.Fatalf("巻き戻しに失敗しました: %v", err)
	}

	got, err := os.ReadFile(selfPath)
	if err != nil {
		t.Fatalf("ウォッチドッグが消えています: %v", err)
	}
	if string(got) != "OLD WATCHDOG" {
		t.Errorf("戻っていません: %q", string(got))
	}
	if _, ok := failureRecord(t, dataDir); !ok {
		t.Error("巻き戻したことが記録されていません")
	}
}

// **ウォッチドッグ更新のための終了を、改ざんとして数えないこと。**
//
// エージェントは自分の更新だけでなく、ウォッチドッグを据えてもらうためにも
// 自分から終了する。updatePending が印を 1 つしか見ていないと、
// **ウォッチドッグを更新するたびに agent_exited が 1 件鳴る。**
func TestUpdatePendingCountsTheWatchdogMarkerToo(t *testing.T) {
	dataDir := t.TempDir()
	if updatePending(dataDir) {
		t.Fatal("印が無いのに true")
	}
	if err := os.WriteFile(wdupdate.MarkerPath(dataDir), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !updatePending(dataDir) {
		t.Error("ウォッチドッグ更新のための終了が、改ざんとして報告されます")
	}
}

// 自己検査は**実際に子プロセスを起こす**。ここだけは差し替えずに見る。
//
// Windows ではスクリプトを直接 exec できないので飛ばす。
// **CI（エージェントのジョブ）は Linux なので、この検査はそこで実行される。**
func TestSelftestRejectsSomethingThatCannotRun(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows では実行可能スクリプトを直接起こせないため（CI は Linux で実行する）")
	}
	dir := t.TempDir()

	broken := filepath.Join(dir, "broken")
	if err := os.WriteFile(broken, []byte("this is not an executable"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := runSelftest(broken); err == nil {
		t.Error("起動できないものを通しました")
	}

	silent := filepath.Join(dir, "silent")
	if err := os.WriteFile(silent, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := runSelftest(silent); err == nil {
		t.Error("何も名乗らないものを通しました（--selftest を知らない実体の可能性）")
	}

	ok := filepath.Join(dir, "ok")
	if err := os.WriteFile(ok, []byte("#!/bin/sh\necho 'edr-watchdog 1.4.13'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := runSelftest(ok); err != nil {
		t.Errorf("正常な実体を落としました: %v", err)
	}
}

// --selftest の出力は「起動できなければ出せない」ものであること。
func TestSelftestOutputNamesTheBinary(t *testing.T) {
	fakeSelf(t, "WATCHDOG")
	out := selftestOutput()
	if !strings.HasPrefix(out, "edr-watchdog ") || !strings.Contains(out, "sha256:") {
		t.Errorf("自己申告の形が違います: %q", out)
	}
}

// **出荷する全プラットフォームで自己更新が有効であること。**
//
// Windows は長らくここで閉じていた —— サービス本体がウォッチドッグで
// `syscall.Exec` が無く、自分でエラー終了して SCM の復旧アクションに起こして
// もらう経路を**実機で確かめていなかった**ため。確かめずに開けると、失敗の形が
// 「ウォッチドッグが上がってこない端末」になる（エージェントごと消える）。
//
// 2026-09-09 に Windows 11 で使い捨てサービスを作って実測し、開けた
// （設計メモ §9-B）。要点は 3 つ:
//
//	・既定では、エラー終了を申告しても復旧アクションは走らない
//	・FAILURE_ACTIONS_ON_NONCRASH_FAILURES を立てると走る
//	・そのフラグは**走っているサービス自身が立てられる**
//
// この検査は「閉じ戻す変更」に気づくためにある。閉じるなら理由も一緒に。
func TestSelfUpdateIsEnabledOnEveryShippedPlatform(t *testing.T) {
	ok, reason := selfUpdateSupported()
	if !ok {
		t.Errorf("%s で自己更新が無効になっています: %s", runtime.GOOS, reason)
	}
}
