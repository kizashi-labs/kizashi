package main

import (
	"os"
	"testing"

	"github.com/edr-platform/agent/internal/wdupdate"
)

// ─── 保護観察 ─────────────────────────────────────────────────────────
//
// 設計メモ §9-C で実測した穴を塞ぐ検査。`--selftest` を通るのに監督ループで
// 落ちる実体を据えると、**5 秒で端末にウォッチドッグもエージェントも
// 残らなかった**。戻す材料は隣にあるのに、使う主体がいなかった。

func writeAttempts(t *testing.T, dataDir, body string) {
	t.Helper()
	if err := os.WriteFile(wdupdate.AttemptsPath(dataDir), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func attemptsExist(dataDir string) bool {
	_, err := os.Stat(wdupdate.AttemptsPath(dataDir))
	return err == nil
}

// **据えただけでは成功ではない。** 観察が始まること。
func TestInstallStartsProbation(t *testing.T) {
	allowSelfUpdate(t)
	dataDir := t.TempDir()
	selfPath := fakeSelf(t, "OLD WATCHDOG")
	stageWatchdog(t, dataDir, selfPath, "NEW WATCHDOG")
	stubSelftest(t, nil)

	if _, err := applySelfUpdate(dataDir); err != nil {
		t.Fatal(err)
	}

	p, err := wdupdate.ReadProbation(dataDir)
	if err != nil || p == nil {
		t.Fatalf("観察が始まっていません: %v %v", p, err)
	}
	if p.Backup != backupBinPath(selfPath) {
		t.Errorf("戻す先が記録されていません: %q", p.Backup)
	}
	if p.Starts != 0 {
		t.Errorf("起動回数の初期値が違います: %d", p.Starts)
	}
}

// ★ **試行回数を据え付けで消さないこと。**
//
// 消すと、戻したあとエージェントが同じ相手をまた置き、また落ち、また戻す、を
// 永久に繰り返す。3 回の歯止めは観察を抜けるまで持ち続ける。
func TestInstallKeepsTheAttemptCounterUntilProbationEnds(t *testing.T) {
	allowSelfUpdate(t)
	dataDir := t.TempDir()
	selfPath := fakeSelf(t, "OLD WATCHDOG")
	stageWatchdog(t, dataDir, selfPath, "NEW WATCHDOG")
	stubSelftest(t, nil)
	writeAttempts(t, dataDir, `{"digest":"x","count":1}`)

	if _, err := applySelfUpdate(dataDir); err != nil {
		t.Fatal(err)
	}
	if !attemptsExist(dataDir) {
		t.Fatal("据え付けで試行回数を消しています。戻したあと同じ相手を無限に置き直します")
	}
}

// 1 回目の起動では戻さない（まだ何も分かっていない）。
func TestFirstStartUnderProbationDoesNotRollBack(t *testing.T) {
	dataDir := t.TempDir()
	selfPath := fakeSelf(t, "NEW WATCHDOG")
	bak := backupBinPath(selfPath)
	if err := os.WriteFile(bak, []byte("OLD WATCHDOG"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := beginProbation(dataDir, bak, "abcd", "1.4.14"); err != nil {
		t.Fatal(err)
	}

	restored, _, err := checkProbation(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if restored != "" {
		t.Fatalf("1 回目で戻しています: %q", restored)
	}
	b, err := os.ReadFile(selfPath)
	if err != nil || string(b) != "NEW WATCHDOG" {
		t.Fatalf("実体が入れ替わっています: %q %v", b, err)
	}
	p, _ := wdupdate.ReadProbation(dataDir)
	if p == nil || p.Starts != 1 {
		t.Fatalf("起動回数が数えられていません: %+v", p)
	}
}

// ★ **2 回目の起動で戻すこと。これがこの仕組みの本体。**
//
// 生き延びていれば releaseProbation が印を消しているので、2 回目が来ること
// 自体が「1 回目が生き延びなかった」という意味である。
func TestSecondStartUnderProbationRollsBack(t *testing.T) {
	dataDir := t.TempDir()
	selfPath := fakeSelf(t, "BROKEN WATCHDOG")
	bak := backupBinPath(selfPath)
	if err := os.WriteFile(bak, []byte("OLD WATCHDOG"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := beginProbation(dataDir, bak, "deadbeef", "1.4.14"); err != nil {
		t.Fatal(err)
	}

	if _, _, err := checkProbation(dataDir); err != nil { // 1 回目
		t.Fatal(err)
	}
	restored, _, err := checkProbation(dataDir) // 2 回目
	if err != nil {
		t.Fatal(err)
	}
	if restored != selfPath {
		t.Fatalf("戻していません（返り値 %q）。端末はこのまま監視外に落ちます", restored)
	}
	b, err := os.ReadFile(selfPath)
	if err != nil || string(b) != "OLD WATCHDOG" {
		t.Fatalf("前の版が自分の位置に戻っていません: %q %v", b, err)
	}
	if p, _ := wdupdate.ReadProbation(dataDir); p != nil {
		t.Error("戻したのに観察が続いています")
	}
}

// ★ **戻したことを記録すること。**
//
// §9-C で塞ぎたかったのはここ。記録が無いと、端末が丸ごと落ちたことが
// サーバからは「オフラインになった」としか見えない。
func TestRollbackIsRecordedForTheServer(t *testing.T) {
	dataDir := t.TempDir()
	selfPath := fakeSelf(t, "BROKEN WATCHDOG")
	bak := backupBinPath(selfPath)
	if err := os.WriteFile(bak, []byte("OLD"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := beginProbation(dataDir, bak, "deadbeef", "1.4.14"); err != nil {
		t.Fatal(err)
	}
	_, _, _ = checkProbation(dataDir)
	_, _, _ = checkProbation(dataDir)

	f, ok := failureRecord(t, dataDir)
	if !ok {
		t.Fatal("戻したことを記録していません。サーバからは「オフラインになった」としか見えません")
	}
	if f.SHA256 != "deadbeef" {
		t.Errorf("据えようとした相手のダイジェストが残っていません: %q", f.SHA256)
	}
	if f.Reason == "" {
		t.Error("理由が残っていません")
	}
}

// ★ **戻しても試行回数は残すこと。**
//
// 残さないと、エージェントが同じ相手をまた置き、また落ち、また戻す、を
// 永久に繰り返す。3 回で止まるのは、この回数が生き残っているからである。
func TestRollbackKeepsTheAttemptCounter(t *testing.T) {
	dataDir := t.TempDir()
	selfPath := fakeSelf(t, "BROKEN WATCHDOG")
	bak := backupBinPath(selfPath)
	if err := os.WriteFile(bak, []byte("OLD"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeAttempts(t, dataDir, `{"digest":"deadbeef","count":1}`)
	if err := beginProbation(dataDir, bak, "deadbeef", "1.4.14"); err != nil {
		t.Fatal(err)
	}
	_, _, _ = checkProbation(dataDir)
	_, _, _ = checkProbation(dataDir)

	if !attemptsExist(dataDir) {
		t.Fatal("戻すときに試行回数を消しています。同じ相手を無限に置き直します")
	}
}

// 生き延びたら観察を解き、そこで初めて試行回数を消す。
func TestSurvivingReleasesProbationAndClearsAttempts(t *testing.T) {
	dataDir := t.TempDir()
	selfPath := fakeSelf(t, "NEW WATCHDOG")
	writeAttempts(t, dataDir, `{"digest":"abcd","count":1}`)
	if err := beginProbation(dataDir, backupBinPath(selfPath), "abcd", "1.4.14"); err != nil {
		t.Fatal(err)
	}

	p, err := wdupdate.ReadProbation(dataDir)
	if err != nil || p == nil {
		t.Fatalf("観察が始まっていません: %v", err)
	}
	releaseProbation(dataDir, p)

	if p, _ := wdupdate.ReadProbation(dataDir); p != nil {
		t.Error("観察が解けていません")
	}
	if attemptsExist(dataDir) {
		t.Error("観察を抜けたのに試行回数が残っています。次の更新が 1 回目から数え直せません")
	}
}

// 観察していないときは何もしない（通常経路）。
func TestNoProbationIsANoOp(t *testing.T) {
	dataDir := t.TempDir()
	restored, _, err := checkProbation(dataDir)
	if err != nil || restored != "" {
		t.Fatalf("印が無いのに動いています: %q %v", restored, err)
	}
	releaseProbation(dataDir, nil) // 観察していなければ何もしないこと
	armProbationRelease(dataDir, nil)
}

// 壊れた印は片付ける。**残すと毎回ここで転ぶ。**
// 戻し先が分からない以上、戻しにはいかない。
func TestUnreadableProbationMarkerIsClearedNotActedOn(t *testing.T) {
	dataDir := t.TempDir()
	selfPath := fakeSelf(t, "NEW WATCHDOG")
	if err := os.WriteFile(wdupdate.ProbationPath(dataDir), []byte("{壊れている"), 0o644); err != nil {
		t.Fatal(err)
	}

	restored, _, err := checkProbation(dataDir)
	if err == nil {
		t.Error("壊れた印を黙って捨てています")
	}
	if restored != "" {
		t.Errorf("戻し先が分からないのに戻しています: %q", restored)
	}
	if _, statErr := os.Stat(wdupdate.ProbationPath(dataDir)); statErr == nil {
		t.Error("壊れた印が残っています。起動のたびにここで転びます")
	}
	b, _ := os.ReadFile(selfPath)
	if string(b) != "NEW WATCHDOG" {
		t.Errorf("実体を触っています: %q", b)
	}
}

// 戻す先が無ければ、観察を解いたうえで失敗として記録する。
// **解かないと起動のたびに同じ失敗を繰り返す。**
func TestRollbackWithoutBackupIsRecordedAndStops(t *testing.T) {
	dataDir := t.TempDir()
	fakeSelf(t, "BROKEN WATCHDOG")
	if err := beginProbation(dataDir, "C:/nowhere/edr-watchdog.bak", "deadbeef", "1.4.14"); err != nil {
		t.Fatal(err)
	}
	_, _, _ = checkProbation(dataDir)
	if _, _, err := checkProbation(dataDir); err == nil {
		t.Fatal("戻せなかったのに成功として扱っています")
	}
	if p, _ := wdupdate.ReadProbation(dataDir); p != nil {
		t.Error("戻せないのに観察が続いています。起動のたびに同じ失敗を繰り返します")
	}
	if _, ok := failureRecord(t, dataDir); !ok {
		t.Error("戻せなかったことを記録していません")
	}
}

// ★ **許す起動回数は、Windows の復旧アクション数と噛み合っていなければならない。**
//
//	復旧 1 回目: 新しい実体 (Starts=1)
//	復旧 2 回目: 新しい実体 (Starts=2) → 戻す
//	復旧 3 回目: 戻した実体
//
// 出荷している `sc failure` は 3 回きり（install.ps1 / ensureRestartConfig）。
// probationMaxStarts を 3 にすると、戻した実体を起こす回が無くなり、
// **端末にウォッチドッグが残らない**。数字を動かすときはここで落ちる。
func TestProbationBudgetFitsTheWindowsRecoveryActions(t *testing.T) {
	const shippedRecoveryActions = 3
	if probationMaxStarts+1 > shippedRecoveryActions {
		t.Fatalf("観察に %d 回使うと、戻した実体を起こす回が残りません（復旧アクションは %d 回）",
			probationMaxStarts, shippedRecoveryActions)
	}
	if probationMaxStarts < 2 {
		t.Fatalf("%d では据えた直後の 1 回目で戻してしまい、更新が一度も成立しません", probationMaxStarts)
	}
}
