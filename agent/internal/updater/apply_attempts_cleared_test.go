// apply_attempts_cleared_test.go — 成功した更新の試行記録が片付くこと。
//
// 実測 (2026-10-14): 検証端末 WIN-ENDPOINT-01 と WIN-ENDPOINT-02 は 1.4.26 への
// 更新に成功して 1.4.26 で動いていたのに、`.update-attempts` が attempts=2 の
// まま残っていた。上限は 3 なので、**同じ実体がもう一度配られたら残り 1 回**で
// 打ち切られる。打ち切りの文言は「入れ替えが失敗しています」だが、入れ替えは
// 成功していた。
//
// 歯止めは壊れた環境を数分で打ち切るためのもので、**直った更新を打ち切るための
// ものではない**。ウォッチドッグ側は観察を抜けた時点で自分の記録を消している
// (cmd/watchdog の releaseProbation)。この非対称がこの欠陥だった。

package updater

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/agent/internal/wdupdate"
)

// 走っている実体のダイジェストで書かれた記録は捨てる。入れ替わった証拠である。
func TestAttemptsAreClearedOnceTheBinaryIsInPlace(t *testing.T) {
	dataDir := t.TempDir()
	self := fakeSelf(t, "新しい実体")
	u := settledUpdater(t, dataDir, "1.4.26")

	writeAttempts(t, dataDir, self, 2)
	u.clearAttemptsIfApplied()

	if _, err := os.Stat(filepath.Join(dataDir, ".update-attempts")); !os.IsNotExist(err) {
		t.Fatalf("成功した更新の記録が残っています: %v", readAttempts(t, dataDir))
	}
}

// **ここが本題。** 片付いていないと、同じ実体がもう一度配られたときに
// 残り 1 回で永久に断るようになる。検証端末 2 台が現にその 1 回手前にいた。
func TestAppliedContentCanBeOfferedAgain(t *testing.T) {
	dataDir := t.TempDir()
	self := fakeSelf(t, "新しい実体")
	u := settledUpdater(t, dataDir, "1.4.26")

	// 入れ替えの最中に適用が二度走った後の、実機で見たとおりの状態。
	writeAttempts(t, dataDir, self, maxApplyAttempts-1)

	u.clearAttemptsIfApplied()

	info := &UpdateInfo{Version: "1.4.26", Checksum: "sha256:" + self}
	if u.attemptsExhausted(applyAttemptKey(info)) {
		t.Fatal("入れ替えに成功した実体を、成功の数え上げで打ち切っています")
	}
	// 1 回分しか残っていない状態からでも、記録が消えているので満額から数え直す。
	u.recordAttempt(applyAttemptKey(info))
	if got := readAttempts(t, dataDir).Attempts; got != 1 {
		t.Errorf("数え直していません: attempts = %d, want 1", got)
	}
}

// 入れ替わっていない記録は残す。**歯止めそのものを外してはならない。**
func TestAttemptsForAnotherBinaryAreKept(t *testing.T) {
	dataDir := t.TempDir()
	fakeSelf(t, "いま走っている実体")
	u := settledUpdater(t, dataDir, "1.4.25")

	other := strings.Repeat("c", 64) // まだ据わっていない相手
	writeAttempts(t, dataDir, other, maxApplyAttempts)

	u.clearAttemptsIfApplied()

	if a := readAttempts(t, dataDir); a.Version != other || a.Attempts != maxApplyAttempts {
		t.Fatalf("据わっていない相手の記録を消しています: %+v", a)
	}
	if !u.attemptsExhausted(other) {
		t.Error("回り続ける端末を打ち切る歯止めが外れています")
	}
}

// 自分のダイジェストが読めないときは触らない。**「読めない」を「入れ替わった」と
// 読み替えると、歯止めを外す側へ倒れる。**
func TestUnreadableSelfDigestKeepsTheRecord(t *testing.T) {
	dataDir := t.TempDir()
	withExecutablePath(t, func() (string, error) {
		return "", os.ErrNotExist
	})
	u := settledUpdater(t, dataDir, "1.4.26")

	digest := strings.Repeat("d", 64)
	writeAttempts(t, dataDir, digest, maxApplyAttempts)

	u.clearAttemptsIfApplied()

	if a := readAttempts(t, dataDir); a.Version != digest {
		t.Fatalf("自分のダイジェストが読めないのに記録を消しています: %+v", a)
	}
}

// 記録が無い・壊れているときに転ばないこと。片付けは本筋ではないので、
// ここで失敗を上げてはならない。
func TestClearingIsQuietWithoutAUsableRecord(t *testing.T) {
	dataDir := t.TempDir()
	fakeSelf(t, "実体")
	u := settledUpdater(t, dataDir, "1.4.26")

	u.clearAttemptsIfApplied() // 記録が無い

	if err := os.WriteFile(filepath.Join(dataDir, ".update-attempts"), []byte("{壊れた"), 0o644); err != nil {
		t.Fatal(err)
	}
	u.clearAttemptsIfApplied() // 壊れている

	if _, err := os.Stat(filepath.Join(dataDir, ".update-attempts")); err != nil {
		t.Error("壊れた記録まで消しています（読めないものを消すのは別の判断）")
	}
}

// **片付けは問い合わせの前に起きること。** 後ろに置くと、サーバへ届かない
// 端末では永久に片付かない —— 片付けが要る端末は、まさに更新が絡んで
// 不調になった端末である。
func TestCheckClearsBeforeAskingTheServer(t *testing.T) {
	dataDir := t.TempDir()
	self := fakeSelf(t, "新しい実体")

	asked := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = true
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	u := New(srv.URL, "agent-1", "1.4.26", dataDir)
	u.startedAt = time.Now().Add(-clearAttemptsAfterUptime)
	writeAttempts(t, dataDir, self, 2)

	if _, err := u.Check(context.Background()); err != nil {
		t.Fatalf("Check が失敗しています: %v", err)
	}
	if !asked {
		t.Fatal("サーバへ問い合わせていません（この検査の前提が崩れています）")
	}
	if _, err := os.Stat(filepath.Join(dataDir, ".update-attempts")); !os.IsNotExist(err) {
		t.Error("Check が試行記録を片付けていません")
	}
}

// fakeSelf は「いま走っている実行ファイル」を差し替え、そのダイジェストを返す。
func fakeSelf(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "edr-agent")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	withExecutablePath(t, func() (string, error) { return path, nil })

	d, err := wdupdate.FileSHA256(path)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func withExecutablePath(t *testing.T, fn func() (string, error)) {
	t.Helper()
	prev := executablePath
	executablePath = fn
	t.Cleanup(func() { executablePath = prev })
}

// settledUpdater は「巻き戻し窓を抜けた」エージェントの Updater を返す。
// 片付けはそれまで起きないので、片付けそのものを見る検査はこれを使う。
func settledUpdater(t *testing.T, dataDir, version string) *Updater {
	t.Helper()
	u := New("http://127.0.0.1:1", "agent-1", version, dataDir)
	u.startedAt = time.Now().Add(-clearAttemptsAfterUptime)
	return u
}
