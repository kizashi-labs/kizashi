package updater

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime"
	"testing"

	"github.com/edr-platform/agent/internal/buildvariant"
	"github.com/edr-platform/agent/internal/wdupdate"
)

// update-check に何を名乗るかは、サーバ側の判定の入力そのものである。
//
// 2026-09-23、検証端末 WIN-ENDPOINT-01 のエージェントが 9/16 のビルドのまま
// 1 週間取り残されていた。新旧どちらも v1.4.14 を名乗るため、版だけを見る
// サーバが永久に「最新です」と答えていたのが原因で、修正はサーバとエージェントの
// 両側から成る —— サーバが sha256 を見るようにしても、**エージェントが送らなければ
// 何も変わらない。** ここで押さえるのはエージェント側の半分。
func TestCheckNamesItsOwnDigest(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	want, err := wdupdate.FileSHA256(exe)
	if err != nil {
		t.Fatalf("FileSHA256: %v", err)
	}

	var got url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.URL.Query()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"up_to_date": true}`))
	}))
	defer srv.Close()

	u := New(srv.URL, "agent-1", "1.4.14", t.TempDir())
	if _, err := u.Check(context.Background()); err != nil {
		t.Fatalf("Check: %v", err)
	}

	if got.Get("sha256") != want {
		t.Errorf("sha256 = %q, want 実行ファイルの %q", got.Get("sha256"), want)
	}

	// 版・OS・アーキテクチャ・ビルド版も従来どおり送れていること。ダイジェストを
	// 足したせいでこれらが欠けると、この旗を知らないサーバが壊れる。
	for _, tc := range []struct{ key, want string }{
		{"version", "1.4.14"},
		{"platform", runtime.GOOS},
		{"arch", runtime.GOARCH},
		{"variant", buildvariant.Name},
	} {
		if got.Get(tc.key) != tc.want {
			t.Errorf("%s = %q, want %q", tc.key, got.Get(tc.key), tc.want)
		}
	}
}

// 自分のダイジェストを取れないときは **何も名乗らない。**
//
// 空文字を送ると、サーバ側はそれを「配っている実体と違う」と読みかねない。
// 比較材料が無いことは、違うことではない —— 取り違えると 14 MB の
// ダウンロードが毎時走る。
func TestCheckOmitsTheDigestWhenItCannotBeRead(t *testing.T) {
	orig := executablePath
	executablePath = func() (string, error) { return "", os.ErrNotExist }
	defer func() { executablePath = orig }()

	var raw string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"up_to_date": true}`))
	}))
	defer srv.Close()

	u := New(srv.URL, "agent-1", "1.4.14", t.TempDir())
	if _, err := u.Check(context.Background()); err != nil {
		t.Fatalf("Check: %v", err)
	}

	q, err := url.ParseQuery(raw)
	if err != nil {
		t.Fatalf("ParseQuery(%q): %v", raw, err)
	}
	if _, ok := q["sha256"]; ok {
		t.Errorf("sha256 を付けています (%q)。取れないときは付けないこと", raw)
	}
}

// ダイジェストは走っている間は変わらないので、二度目以降は取り直さない。
// 14 MB のハッシュを毎時取り直す意味が無い。
func TestCheckHashesItselfOnlyOnce(t *testing.T) {
	orig := executablePath
	calls := 0
	executablePath = func() (string, error) {
		calls++
		return orig()
	}
	defer func() { executablePath = orig }()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"up_to_date": true}`))
	}))
	defer srv.Close()

	u := New(srv.URL, "agent-1", "1.4.14", t.TempDir())
	for i := 0; i < 3; i++ {
		if _, err := u.Check(context.Background()); err != nil {
			t.Fatalf("Check %d 回目: %v", i+1, err)
		}
	}
	if calls != 1 {
		t.Errorf("実行ファイルを %d 回読んでいます。1 回で足ります", calls)
	}
}
