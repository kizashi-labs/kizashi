package updater

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/edr-platform/agent/internal/wdupdate"
)

// writeFailure は cmd/watchdog が書く失敗記録を置く。
func writeFailure(t *testing.T, dataDir, reason, digest string) {
	t.Helper()
	b, err := json.Marshal(map[string]string{
		"sha256": digest, "reason": reason, "at": "2026-09-10T01:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wdupdate.FailedPath(dataDir), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func fakeWatchdogBinary(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "edr-watchdog")
	if err := os.WriteFile(p, []byte("WATCHDOG"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// **据え付けの失敗がサーバへ届くこと。**
//
// これが無い間、失敗は端末のログにしか出ず、「更新に失敗している端末が何台あるか」
// を数えられなかった —— #1076 で踏んだ「端末だけが知っている失敗」の型。
func TestWatchdogFailureReachesTheServer(t *testing.T) {
	dataDir := t.TempDir()
	writeFailure(t, dataDir, "自己検査に失敗しました: exec format error", "deadbeef")

	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agents/agent-1/watchdog-status" {
			t.Errorf("宛先が違います: %s", r.URL.Path)
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("本文を読めません: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	u := New(srv.URL, "agent-1", "1.4.12", dataDir)
	failure, err := ReadWatchdogFailure(dataDir)
	if err != nil || failure == nil {
		t.Fatalf("失敗記録を読めません: %v", err)
	}
	if err := u.ReportWatchdogStatus(context.Background(), fakeWatchdogBinary(t), "1.4.12", failure); err != nil {
		t.Fatalf("報告できません: %v", err)
	}

	if got["error"] != "自己検査に失敗しました: exec format error" {
		t.Errorf("失敗の理由が届いていません: %v", got["error"])
	}
	if got["error_sha256"] != "deadbeef" {
		t.Errorf("据えようとした相手のダイジェストが届いていません: %v", got["error_sha256"])
	}
	// **いま入っている実体のダイジェストも送る。** 版は空でありうるので、
	// 新旧の判定はこちらで行う。
	if got["sha256"] == nil || got["sha256"] == "" {
		t.Error("入っている実体のダイジェストが届いていません")
	}
	if got["version"] != "1.4.12" {
		t.Errorf("版が届いていません: %v", got["version"])
	}
}

// **送れなかったら記録を消さないこと。**
//
// 送る前に消すと、サーバが受け取れなかった失敗がどこにも残らない ——
// この経路が塞ごうとしている穴そのものになる。
func TestFailureRecordSurvivesAFailedSend(t *testing.T) {
	dataDir := t.TempDir()
	writeFailure(t, dataDir, "据えられません", "cafe")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	u := New(srv.URL, "agent-1", "1.4.12", dataDir)
	failure, _ := ReadWatchdogFailure(dataDir)
	if err := u.ReportWatchdogStatus(context.Background(), fakeWatchdogBinary(t), "", failure); err == nil {
		t.Fatal("サーバが 500 を返したのに成功として扱っています")
	}
	if _, err := os.Stat(wdupdate.FailedPath(dataDir)); err != nil {
		t.Error("送れていないのに失敗記録を消しています。この失敗は永久に見えなくなります")
	}
}

// 記録が無いときは「失敗なし」を送る（＝サーバは記録を消せる）。
//
// 直った端末が失敗したままに見えると、**直したことが分からない**。
func TestReportWithoutFailureSendsNoError(t *testing.T) {
	dataDir := t.TempDir()

	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	u := New(srv.URL, "agent-1", "1.4.12", dataDir)
	failure, err := ReadWatchdogFailure(dataDir)
	if err != nil || failure != nil {
		t.Fatalf("記録が無いのに読めています: %v %v", failure, err)
	}
	if err := u.ReportWatchdogStatus(context.Background(), fakeWatchdogBinary(t), "1.4.12", nil); err != nil {
		t.Fatalf("報告できません: %v", err)
	}
	if _, ok := got["error"]; ok {
		t.Errorf("失敗が無いのに error を送っています: %v", got["error"])
	}
}

// **据えられない端末からは報告しないこと。**
//
// 監督者が場所を教えてこない（自己更新に対応していない古いウォッチドッグ）端末が
// 「異常なし」を送ると、対応済みの端末と見分けがつかなくなる。サーバ側は
// 報告の無い端末を silent として別に数えるので、ここで黙ることに意味がある。
func TestNoReportWhenTheWatchdogCannotBeUpdated(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	u := New(srv.URL, "agent-1", "1.4.12", t.TempDir())
	if err := u.ReportWatchdogStatus(context.Background(), "", "", nil); err != nil {
		t.Fatalf("error を返しています: %v", err)
	}
	if hits != 0 {
		t.Errorf("場所が分からないのに報告しています: %d 回", hits)
	}
}

// 記録が壊れていても「失敗が起きた」ことは落とさない。
func TestUnparseableFailureRecordIsStillReported(t *testing.T) {
	dataDir := t.TempDir()
	if err := os.WriteFile(wdupdate.FailedPath(dataDir), []byte("{壊れている"), 0o644); err != nil {
		t.Fatal(err)
	}
	failure, err := ReadWatchdogFailure(dataDir)
	// **両方返ること。** 報告を落とさず、解釈できなかったことも伝える。
	// error の位置に nil を置くと、呼び出し側からは「ちゃんと読めた失敗」と
	// 区別がつかない。
	if failure == nil || failure.Error == "" {
		t.Fatal("解釈できない記録を黙って捨てています。据えられていないことが見えなくなります")
	}
	if err == nil {
		t.Error("解釈できなかったことを伝えていません（読めた失敗と区別がつきません）")
	}
}
