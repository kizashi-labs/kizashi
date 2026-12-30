package heartbeat

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/edr-platform/agent/internal/agentauth"
)

// 移行モードのサーバが返した秘密値を保存し、次のハートビートから示すこと。
// 秘密値は 1 回しか発行されないので、ここで落とすと以後は 401 になります。
func TestHTTPSender_SavesIssuedTokenAndPresentsIt(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "agent.toml")
	if err := agentauth.Init(cfg); err != nil {
		t.Fatal(err)
	}

	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Header.Get(agentauth.Header))
		resp := map[string]any{"ok": true}
		if len(seen) == 1 {
			resp["agent_token"] = "issued-once"
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	s := NewHTTPSender(srv.URL, "11111111-1111-1111-1111-111111111111")
	for i := 0; i < 2; i++ {
		if _, err := s.SendHeartbeat(context.Background(), &HeartbeatRequest{}); err != nil {
			t.Fatalf("heartbeat %d: %v", i+1, err)
		}
	}
	if seen[0] != "" || seen[1] != "issued-once" {
		t.Fatalf("示した秘密値 = %q (1 回目は空、2 回目は発行された値のはず)", seen)
	}
	// 再起動しても残っている。
	if err := agentauth.Init(cfg); err != nil || agentauth.Token() != "issued-once" {
		t.Fatalf("保存されていない: %q %v", agentauth.Token(), err)
	}
}

// 401 は、運用者が登録し直すべきだと分かる言い方で返す。
func TestHTTPSender_401SaysReenroll(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	_, err := NewHTTPSender(srv.URL, "x").SendHeartbeat(context.Background(), &HeartbeatRequest{})
	if err == nil {
		t.Fatal("401 がエラーにならない")
	}
}
