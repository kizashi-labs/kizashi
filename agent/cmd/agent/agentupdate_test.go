package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/edr-platform/agent/internal/supervision"
	"github.com/edr-platform/agent/internal/updater"
)

type fakeUpdater struct {
	info     *updater.UpdateInfo
	checkErr error

	applyErr error

	applied  int
	reported []string // heldVersion
	aborts   []string // "kind target"
	cleared  int
	clearErr error
	packaged []string // "kind heldVersion"
}

func (f *fakeUpdater) Check(context.Context) (*updater.UpdateInfo, error) { return f.info, f.checkErr }
func (f *fakeUpdater) Apply(context.Context, *updater.UpdateInfo) error {
	f.applied++
	return f.applyErr
}
func (f *fakeUpdater) ReportUpdateAbort(_ context.Context, kind string, _ error, target string) error {
	f.aborts = append(f.aborts, kind+" "+target)
	return nil
}
func (f *fakeUpdater) ReportUpdateNotAborted(context.Context) error {
	if f.clearErr != nil {
		return f.clearErr
	}
	f.cleared++
	return nil
}
func (f *fakeUpdater) ReportUnsupervised(_ context.Context, _ string, held string) error {
	f.reported = append(f.reported, held)
	return nil
}
func (f *fakeUpdater) ReportPackageManaged(_ context.Context, kind, held string) error {
	f.packaged = append(f.packaged, kind+" "+held)
	return nil
}

func fixed(s supervision.State) func() supervision.Result {
	return func() supervision.Result { return supervision.Result{State: s, Reason: "test", ParentPID: 1} }
}

var offer = &updater.UpdateInfo{Version: "1.4.20", URL: "/downloads/edr-agent-linux-amd64", Checksum: "sha256:abcd"}

// **監督されていないエージェントに更新を提示しても、止まらない。**
//
// 2026-09-29、RHEL 機 LINUX-ENDPOINT-01: agent だけが入った端末が 1.4.20 を
// 適用して終了コード 0 で終わり、systemd は起こし直さず、約 3 時間テレメトリが
// 途絶えた。applyAgentUpdate が true を返すと main は cancel() して終了する。
func TestUnsupervisedAgentKeepsRunningWhenOfferedAnUpdate(t *testing.T) {
	f := &fakeUpdater{info: offer}
	if applyAgentUpdate(context.Background(), f, newUpdateAbortState(), fixed(supervision.Unsupervised), "test") {
		t.Fatal("監督されていないのに停止に入りました。入れ替える者も起こし直す者もいません")
	}
	if f.applied != 0 {
		t.Errorf("Apply が %d 回呼ばれました。監督されていなければ適用しないこと", f.applied)
	}
	if len(f.reported) != 1 || f.reported[0] != "1.4.20" {
		t.Errorf("保留した版をサーバへ報告していません: %v", f.reported)
	}
}

// 更新が提示されていなくても、監督されていないことは報告する。次のリリースで
// 止まる端末を、出る前に数えられるように。
func TestUnsupervisedIsReportedWithoutAnOffer(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    *fakeUpdater
	}{
		{"最新", &fakeUpdater{}},
		{"確認に失敗", &fakeUpdater{checkErr: errors.New("boom")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if applyAgentUpdate(context.Background(), tc.f, newUpdateAbortState(), fixed(supervision.Unsupervised), "test") {
				t.Fatal("停止に入りました")
			}
			if len(tc.f.reported) != 1 || tc.f.reported[0] != "" {
				t.Errorf("reported = %v, want [\"\"]", tc.f.reported)
			}
		})
	}
}

// 監督下なら従来どおり適用して停止に入る。**判定が常に「監督外」を返すように
// 壊れても、上のテストは通ってしまう**ので、こちらで反対側を押さえる。
func TestSupervisedAgentStillApplies(t *testing.T) {
	for _, s := range []supervision.State{supervision.Supervised, supervision.Unknown} {
		t.Run(s.String(), func(t *testing.T) {
			f := &fakeUpdater{info: offer}
			if !applyAgentUpdate(context.Background(), f, newUpdateAbortState(), fixed(s), "test") {
				t.Fatal("適用して停止に入るべきところで入りませんでした")
			}
			if f.applied != 1 {
				t.Errorf("Apply = %d 回, want 1", f.applied)
			}
			if len(f.reported) != 0 {
				t.Errorf("監督外の報告を出しています: %v", f.reported)
			}
		})
	}
}

// 本物の updater.Updater とサーバ（httptest）で通す。
//
// サーバは 1.4.20 を提示する。監督されていないエージェントは
//   - 停止に入らない
//   - 署名済みマニフェストもバイナリも取りに行かない（＝適用に入っていない）
//   - .update-pending を書かない
//   - watchdog-status へ「監督下にない・1.4.20 を保留」を送る
//
// Apply はマニフェストが無ければ失敗して false を返すので、戻り値だけを見ると
// 「適用しようとして失敗した」場合も通ってしまう。**サーバに何が来たか**で見る。
func TestUnsupervisedAgentAgainstRealUpdater(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	var reportBody map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		paths = append(paths, r.URL.Path)
		switch {
		case strings.HasSuffix(r.URL.Path, "/update-check"):
			_ = json.NewEncoder(w).Encode(offer)
		case strings.HasSuffix(r.URL.Path, "/watchdog-status"):
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &reportBody)
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dataDir := t.TempDir()
	upd := updater.New(srv.URL, "11111111-1111-1111-1111-111111111111", "1.4.19", dataDir)

	if applyAgentUpdate(context.Background(), upd, newUpdateAbortState(), fixed(supervision.Unsupervised), "test") {
		t.Fatal("監督されていないのに停止に入りました")
	}

	mu.Lock()
	defer mu.Unlock()
	for _, p := range paths {
		if strings.Contains(p, "release-manifest") || strings.Contains(p, "download") {
			t.Errorf("適用に入っています（%s を取りに行った）", p)
		}
	}
	if _, err := os.Stat(filepath.Join(dataDir, ".update-pending")); err == nil {
		t.Error(".update-pending が書かれています。ウォッチドッグの居ない端末で、誰も据えない印です")
	}
	if reportBody == nil {
		t.Fatalf("watchdog-status へ報告していません（届いた要求: %v）", paths)
	}
	if e := reportBody["error"]; !strings.HasPrefix(e, updater.UnsupervisedPrefix) || !strings.Contains(e, "1.4.20") {
		t.Errorf("報告の文言が想定と違います: %q", e)
	}
}

// main の更新経路が applyAgentUpdate と本物の判定器を通っていること。
// ここを迂回して upd.Apply を直接呼ぶと、上のテストは全部通ったまま、
// 監督されていない端末がまた黙って止まる。
func TestMainAppliesUpdatesOnlyThroughSupervisionGate(t *testing.T) {
	src := readMainSource(t)
	if !strings.Contains(src, "applyAgentUpdate(ctx, upd, updateAborts, supervision.Detect, label)") {
		t.Error("main.go の更新経路が applyAgentUpdate(ctx, upd, updateAborts, supervision.Detect, label) を通っていません")
	}
	if strings.Contains(src, "upd.Apply(") {
		t.Error("main.go が upd.Apply を直接呼んでいます。監督の判定を迂回しています")
	}
}

// **更新の中止はサーバへ届く。**
//
// 2026-10-01 から 4 日間、RHEL 検証端末（手ビルドで版 0.1.0）は毎時
// 「更新を中止しました: … を 3 回試しましたが…」で止まっていたが、端末の
// ERROR ログにしか出ず、サーバ側の誰も気づかなかった。
func TestUpdateAbortIsReportedWithItsKindAndTarget(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"試行の上限", abortErr(t, updater.AbortAttemptsExhausted), updater.AbortAttemptsExhausted + " 1.4.20"},
		{"降格", &updater.ErrDowngradeRefused{Current: "1.5.0", Offered: "1.4.20", Reason: "x"}, updater.AbortDowngrade + " 1.4.20"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeUpdater{info: offer, applyErr: tc.err}
			if applyAgentUpdate(context.Background(), f, newUpdateAbortState(), fixed(supervision.Supervised), "test") {
				t.Fatal("中止したのに停止に入りました")
			}
			if len(f.aborts) != 1 || f.aborts[0] != tc.want {
				t.Errorf("aborts = %v, want [%q]", f.aborts, tc.want)
			}
		})
	}
}

// 一時的な失敗（回線・ディスク）は中止として送らない。送ると回線の揺れが
// 「更新が入らない端末」に見える。
func TestTransientApplyFailureIsNotReportedAsAnAbort(t *testing.T) {
	f := &fakeUpdater{info: offer, applyErr: errors.New("download binary: server returned 502")}
	applyAgentUpdate(context.Background(), f, newUpdateAbortState(), fixed(supervision.Supervised), "test")
	if len(f.aborts) != 0 {
		t.Errorf("一時的な失敗を中止として送りました: %v", f.aborts)
	}
}

// 直ったら（最新と言われたら）記録を消させる。**消すのは 1 回だけ** ——
// 健全な端末が毎時 POST し続けないように。起動直後は前のプロセスの中止が
// 残っているかもしれないので、最初の「最新」で 1 回消す。
func TestAbortIsClearedOnceWhenUpToDate(t *testing.T) {
	st := newUpdateAbortState()
	f := &fakeUpdater{}

	// 起動直後の「最新」: 1 回消す。
	applyAgentUpdate(context.Background(), f, st, fixed(supervision.Supervised), "startup")
	applyAgentUpdate(context.Background(), f, st, fixed(supervision.Supervised), "periodic")
	if f.cleared != 1 {
		t.Fatalf("起動後の解消報告 = %d 回, want 1", f.cleared)
	}

	// 中止 → 次に最新と言われたら、もう一度消す。
	f.info, f.applyErr = offer, abortErr(t, updater.AbortUnverifiable)
	applyAgentUpdate(context.Background(), f, st, fixed(supervision.Supervised), "periodic")
	f.info, f.applyErr = nil, nil
	applyAgentUpdate(context.Background(), f, st, fixed(supervision.Supervised), "periodic")
	applyAgentUpdate(context.Background(), f, st, fixed(supervision.Supervised), "periodic")
	if f.cleared != 2 {
		t.Errorf("中止の後の解消報告 = 計 %d 回, want 2", f.cleared)
	}
}

// 消せなかったら次の周期でまた試す（古いサーバの 404・回線断）。
func TestFailedClearIsRetried(t *testing.T) {
	st := newUpdateAbortState()
	f := &fakeUpdater{clearErr: errors.New("サーバが 404 を返しました")}
	applyAgentUpdate(context.Background(), f, st, fixed(supervision.Supervised), "startup")
	f.clearErr = nil
	applyAgentUpdate(context.Background(), f, st, fixed(supervision.Supervised), "periodic")
	if f.cleared != 1 {
		t.Errorf("解消の報告を再試行していません (cleared=%d)", f.cleared)
	}
}

// 本物の Updater で、2026-10-01 の形をそのまま通す: 版 0.1.0 の端末に 1.4.21 を
// 提示し、同じ実体の適用を上限まで試した記録がある。/update-status に
// attempts_exhausted が、提示された版と自分の版つきで届くこと。
func TestAttemptsExhaustedReachesTheServer(t *testing.T) {
	var mu sync.Mutex
	var got map[string]any
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/update-check"):
			_ = json.NewEncoder(w).Encode(&updater.UpdateInfo{Version: "1.4.21", URL: "/downloads/x"})
		case strings.HasSuffix(r.URL.Path, "/update-status"):
			gotPath = r.URL.Path
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &got)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dataDir := t.TempDir()
	// 版しか無い提示は版で数える（applyAttemptKey）。
	if err := os.WriteFile(filepath.Join(dataDir, ".update-attempts"),
		[]byte(`{"version":"1.4.21","attempts":3}`), 0o644); err != nil {
		t.Fatal(err)
	}
	upd := updater.New(srv.URL, "11111111-3700-4cd8-993e-c59b02c4f8cf", "0.1.0", dataDir)

	if applyAgentUpdate(context.Background(), upd, newUpdateAbortState(), fixed(supervision.Supervised), "periodic") {
		t.Fatal("中止したのに停止に入りました")
	}
	mu.Lock()
	defer mu.Unlock()
	if got == nil {
		t.Fatal("中止がサーバへ届いていません")
	}
	if !strings.HasSuffix(gotPath, "/11111111-3700-4cd8-993e-c59b02c4f8cf/update-status") ||
		got["aborted"] != true || got["kind"] != updater.AbortAttemptsExhausted ||
		got["target_version"] != "1.4.21" || got["current_version"] != "0.1.0" ||
		!strings.HasPrefix(got["error"].(string), "更新を中止しました") {
		t.Errorf("届いた報告が想定と違います: %s %v", gotPath, got)
	}
}

// abortErr は種類 kind の中止を、本物の Apply の経路で作る。
func abortErr(t *testing.T, kind string) error {
	t.Helper()
	dataDir := t.TempDir()
	switch kind {
	case updater.AbortAttemptsExhausted:
		if err := os.WriteFile(filepath.Join(dataDir, ".update-attempts"),
			[]byte(`{"version":"1.4.20","attempts":3}`), 0o644); err != nil {
			t.Fatal(err)
		}
		err := updater.New("http://127.0.0.1:1", "a", "1.4.19", dataDir).
			Apply(context.Background(), &updater.UpdateInfo{Version: "1.4.20"})
		return err
	case updater.AbortUnverifiable:
		srv := httptest.NewServer(http.NotFoundHandler())
		defer srv.Close()
		return updater.New(srv.URL, "a", "1.4.19", dataDir).
			Apply(context.Background(), &updater.UpdateInfo{Version: "1.4.20"})
	}
	t.Fatalf("abortErr: %s は作れません", kind)
	return nil
}

// **パッケージ（deb / rpm）で入れた端末は自己更新しない**（台帳 P1-13）。入れ替える
// 先（/usr/local/bin）に書けず、毎回 read-only file system で落ちて旧版のまま
// だった（2026-12-07 実測）。監督されていても据えず、保留した版を報告する。
func TestPackageManagedAgentDoesNotSelfUpdate(t *testing.T) {
	old := packageManaged
	packageManaged = func() (bool, string) { return true, "deb" }
	defer func() { packageManaged = old }()

	f := &fakeUpdater{info: offer}
	if applyAgentUpdate(context.Background(), f, newUpdateAbortState(), fixed(supervision.Supervised), "test") {
		t.Fatal("パッケージ管理下なのに停止に入りました（入れ替えは失敗し、旧版で起き直すだけ）")
	}
	if f.applied != 0 {
		t.Errorf("Apply が %d 回呼ばれました", f.applied)
	}
	if len(f.packaged) != 1 || f.packaged[0] != "deb 1.4.20" {
		t.Errorf("保留した版と種類をサーバへ報告していません: %v", f.packaged)
	}

	// 提示が無くても報告する（次のリリースで届かない端末を先に数えるため）。
	f = &fakeUpdater{}
	applyAgentUpdate(context.Background(), f, newUpdateAbortState(), fixed(supervision.Supervised), "test")
	if len(f.packaged) != 1 || f.packaged[0] != "deb " {
		t.Errorf("提示が無いときも報告すること: %v", f.packaged)
	}
}

// 印が無ければ（スクリプトで入れた端末）従来どおり適用する。
func TestNotPackageManagedStillApplies(t *testing.T) {
	old := packageManaged
	packageManaged = func() (bool, string) { return false, "" }
	defer func() { packageManaged = old }()

	f := &fakeUpdater{info: offer}
	if !applyAgentUpdate(context.Background(), f, newUpdateAbortState(), fixed(supervision.Supervised), "test") {
		t.Fatal("パッケージ管理下でないのに適用しませんでした")
	}
	if len(f.packaged) != 0 {
		t.Errorf("パッケージ管理下でないのに報告しました: %v", f.packaged)
	}
}

// パッケージ管理下の端末を apt / yum で最新にしたら、以前の自己更新が残した
// 「更新中止」をサーバから消させる（Codex の指摘、#2262）。提示が残っている間は消さない。
func TestPackageManagedClearsAStaleUpdateAbortOnceCurrent(t *testing.T) {
	old := packageManaged
	packageManaged = func() (bool, string) { return true, "deb" }
	defer func() { packageManaged = old }()

	aborts := newUpdateAbortState()
	f := &fakeUpdater{info: offer}
	applyAgentUpdate(context.Background(), f, aborts, fixed(supervision.Supervised), "test")
	if f.cleared != 0 {
		t.Fatalf("新しい版が提示されているのに中止の記録を消しました")
	}
	f = &fakeUpdater{} // 最新と言われた
	applyAgentUpdate(context.Background(), f, aborts, fixed(supervision.Supervised), "test")
	if f.cleared != 1 {
		t.Errorf("最新になったのに中止の記録を消させていません（画面に「更新中止」が残る）: %d", f.cleared)
	}
}
