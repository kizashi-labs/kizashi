package urlredact

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// 秘密の形をした値は gitleaks の許可の形（test…）に合わせる。
const secretPath = "/services/T000/B000/testSECRETtoken"

// 実際の http.Client の時間切れを起こし、エラーに URL の秘密が残らないこと。
// 2026-12-04 に検証 EC2 の api ログへ webhook URL が出たのと同じ形。
func TestRealClientTimeoutDoesNotLeakThePath(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+secretPath+"?token=testQUERY", nil)
	_, err := http.DefaultClient.Do(req)
	if err == nil {
		t.Fatal("時間切れになりませんでした")
	}
	if !strings.Contains(err.Error(), "testSECRETtoken") {
		t.Fatalf("前提が崩れています: 素のエラーに URL が入っていません: %v", err)
	}

	got := Err(fmt.Errorf("slack APIリクエスト失敗: %w", err))
	s := got.Error()
	if strings.Contains(s, "testSECRETtoken") || strings.Contains(s, "testQUERY") || strings.Contains(s, "/services/") {
		t.Errorf("伏せた後にも URL の秘密が残っています: %s", s)
	}
	if !strings.Contains(s, "slack APIリクエスト失敗") || !strings.Contains(s, "/…") {
		t.Errorf("文脈か送信先のホストが落ちています: %s", s)
	}
	// 呼び手は時間切れを見分ける。包み直しで原因を失わせない。
	if !errors.Is(got, context.DeadlineExceeded) {
		t.Errorf("errors.Is(DeadlineExceeded) が効かなくなりました: %v", got)
	}
}

func TestDirectURLErrorKeepsItsShape(t *testing.T) {
	_, err := http.Post("http://127.0.0.1:1"+secretPath, "application/json", nil) //nolint:noctx
	if err == nil {
		t.Skip("ポート 1 に繋がってしまいました")
	}
	got := Err(err)
	if strings.Contains(got.Error(), "testSECRETtoken") {
		t.Errorf("URL の秘密が残っています: %v", got)
	}
	if !strings.Contains(got.Error(), "http://127.0.0.1:1/…") {
		t.Errorf("送信先のホストが残っていません: %v", got)
	}
}

func TestErrLeavesOtherErrorsAlone(t *testing.T) {
	if Err(nil) != nil {
		t.Error("nil が nil で返りません")
	}
	e := errors.New("ほかのエラー")
	if Err(e) != e {
		t.Error("*url.Error を含まないエラーまで作り直しています")
	}
}

func TestURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://hooks.slack.com" + secretPath: "https://hooks.slack.com/…",
		"https://user:testPW@example.com/x":    "https://example.com/…",
		"https://example.com":                  "https://example.com",
		"https://example.com/?k=testKEY":       "https://example.com/…",
		"::not a url":                          "<URL 伏せ>",
	} {
		if got := URL(in); got != want {
			t.Errorf("URL(%q) = %q, want %q", in, got, want)
		}
	}
}
