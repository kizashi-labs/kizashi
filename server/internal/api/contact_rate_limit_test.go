package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 問い合わせ先は画面を開くたびに読まれる。ログインと同じ枠（5 分に 10 回）を
// 使うと、画面を見ただけで同じ IP の人のログインが 429 になる。
func TestReadingTheContactDoesNotUseUpTheLoginBudget(t *testing.T) {
	s := newTestServer(t)
	send := func(method, path string) int {
		req := httptest.NewRequest(method, path, strings.NewReader(`{}`))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.router.ServeHTTP(w, req)
		return w.Code
	}
	for i := 0; i < 20; i++ {
		if code := send(http.MethodGet, "/api/v1/contact"); code != http.StatusOK {
			t.Fatalf("%d 回目の GET /contact = %d, want 200", i+1, code)
		}
	}
	if code := send(http.MethodPost, "/api/v1/auth/refresh"); code == http.StatusTooManyRequests {
		t.Error("問い合わせ先を読んだだけで、ログイン側が 429 になりました")
	}
}
