package response

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// セッションのトークンは URL に載せず、Authorization ヘッダで送ること
// （サーバの台帳 P1-30）。URL は逆プロキシのアクセスログに残るが、
// Authorization ヘッダは Caddy が既定でログから伏せる。
//
// 取り出し（poll）と結果の報告（output）の両方を見る。片方だけ直すと、
// もう片方の URL にトークンが残り続ける。
func TestLiveResponseSendsTheTokenInTheHeaderNotTheURL(t *testing.T) {
	const token = "test-session-token"

	type seen struct{ path, auth, query string }
	var (
		mu    sync.Mutex
		calls []seen
		polls int
	)
	gotOutput := make(chan struct{}, 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls = append(calls, seen{r.URL.Path, r.Header.Get("Authorization"), r.URL.RawQuery})
		polls++
		first := polls == 1
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/live-response/poll"):
			if first {
				_, _ = w.Write([]byte(`{"commands":[{"id":"c1","input":"echo hi"}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"commands":[]}`))
		case strings.HasSuffix(r.URL.Path, "/live-response/output"):
			w.WriteHeader(http.StatusOK)
			select {
			case gotOutput <- struct{}{}:
			default:
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	p, err := StartLiveResponse(t.Context(), srv.URL, LiveResponseStartPayload{
		SessionID:   "s1",
		Token:       token,
		CallbackURL: srv.URL,
	})
	if err != nil {
		t.Fatalf("StartLiveResponse: %v", err)
	}
	defer p.Stop()

	select {
	case <-gotOutput:
	case <-time.After(15 * time.Second):
		t.Fatal("結果の報告（/live-response/output）が届きませんでした")
	}

	mu.Lock()
	defer mu.Unlock()
	var sawPoll, sawOutput bool
	for _, c := range calls {
		if strings.Contains(c.query, token) || strings.Contains(c.query, "token=") {
			t.Errorf("%s の URL にトークンが載っています（query=%q）。URL はアクセスログに残ります", c.path, c.query)
		}
		if c.auth != "Bearer "+token {
			t.Errorf("%s の Authorization = %q, want %q", c.path, c.auth, "Bearer "+token)
		}
		sawPoll = sawPoll || strings.HasSuffix(c.path, "/live-response/poll")
		sawOutput = sawOutput || strings.HasSuffix(c.path, "/live-response/output")
	}
	if !sawPoll || !sawOutput {
		t.Fatalf("poll=%v output=%v —— 両方の要求を見ていません", sawPoll, sawOutput)
	}
}
