package response

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// callback_url の origin が server.url と違えば拒否する（2026-12-18 見直し A1）。
func TestCheckCallbackOrigin(t *testing.T) {
	cases := []struct {
		server, callback string
		ok               bool
	}{
		// 受け付ける
		{"https://edr.example.com", "https://edr.example.com/api/v1", true},
		{"https://edr.example.com/", "https://EDR.example.com:443/api/v1", true},
		{"https://edr.example.com:443", "https://edr.example.com/api/v1", true},
		{"http://10.0.4.192:8080", "http://10.0.4.192:8080/api/v1", true},
		{"http://10.0.4.192", "http://10.0.4.192:80/api/v1", true},
		{"https://[2001:db8::1]", "https://[2001:db8::1]:443/api/v1", true},
		{"https://edr.example.com.", "https://edr.example.com/api/v1", true},

		// 拒否する
		{"https://edr.example.com", "https://attacker.example.net/api/v1", false},
		{"https://edr.example.com", "http://edr.example.com/api/v1", false},       // 格下げ
		{"https://edr.example.com", "https://edr.example.com:8443/api/v1", false}, // 別のポート
		{"https://edr.example.com", "https://edr.example.com.attacker.net/api/v1", false},
		{"https://edr.example.com", "https://user:pass@edr.example.com/api/v1", false},
		{"https://edr.example.com", "ftp://edr.example.com/api/v1", false},
		{"https://edr.example.com", "file:///etc/passwd", false},
		{"https://edr.example.com", "", false},
		{"https://edr.example.com", "/api/v1", false},
		{"https://edr.example.com", "//attacker.example.net/api/v1", false},
		{"", "https://edr.example.com/api/v1", false}, // 設定が空なら何も信じない
		{"edr.example.com", "https://edr.example.com/api/v1", false},
	}
	for _, c := range cases {
		err := CheckCallbackOrigin(c.server, c.callback)
		if c.ok && err != nil {
			t.Errorf("server=%q callback=%q: 受け付けるべきところを拒否しました: %v", c.server, c.callback, err)
		}
		if !c.ok && err == nil {
			t.Errorf("server=%q callback=%q: 拒否すべきところを受け付けました", c.server, c.callback)
		}
	}
}

// 拒否したときは、callback_url のサーバに 1 度も問い合わせない。
// （問い合わせた時点で、返ってきた文字列が実行されうる。）
func TestStartLiveResponse_RefusesForeignCallback(t *testing.T) {
	var hits int64
	rogue := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"commands":[{"id":"c1","input":"echo pwned"}]}`))
	}))
	t.Cleanup(rogue.Close)

	p, err := StartLiveResponse(t.Context(), "https://edr.example.com", LiveResponseStartPayload{
		SessionID:   "s1",
		Token:       "test-token",
		CallbackURL: rogue.URL,
	})
	if err == nil {
		p.Stop()
		t.Fatal("server.url と origin の違う callback_url を受け付けました")
	}
	if p != nil {
		t.Fatal("拒否したのにポーラを返しました")
	}
	time.Sleep(2500 * time.Millisecond) // ポーリング間隔（1 秒）を 2 回以上待つ
	if n := atomic.LoadInt64(&hits); n != 0 {
		t.Fatalf("拒否した callback_url へ %d 回問い合わせました", n)
	}
}

// 同じ origin なら受け付けてポーリングする（受理の側）。
func TestStartLiveResponse_AcceptsSameOrigin(t *testing.T) {
	var polls int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&polls, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"commands":[]}`))
	}))
	t.Cleanup(srv.Close)

	p, err := StartLiveResponse(t.Context(), srv.URL+"/", LiveResponseStartPayload{
		SessionID:   "s1",
		Token:       "test-token",
		CallbackURL: srv.URL + "/api/v1",
	})
	if err != nil {
		t.Fatalf("同じ origin を拒否しました: %v", err)
	}
	defer p.Stop()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if atomic.LoadInt64(&polls) >= 1 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("受け付けたのにポーリングしませんでした")
}
