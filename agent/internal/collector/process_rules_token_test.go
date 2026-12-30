package collector

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/edr-platform/agent/internal/agentauth"
)

// プロセス遮断ルールの取得は、端末の秘密値（X-Agent-Token）を載せること。
//
// サーバはこの経路（GET /api/v1/process-rules/agent/:agent_id）を他の agent
// 向け REST と同じ AgentRESTAuth で照合する。載せない版は、照合が始まった
// 時点でルールを 1 本も取れなくなる（遮断が黙って止まる）。
func TestFetchProcessBlockRules_PresentsAgentToken(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "agent.toml")
	if err := os.WriteFile(agentauth.PathFor(cfg), []byte("tok-process-rules\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := agentauth.Init(cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = agentauth.Init(filepath.Join(t.TempDir(), "none.toml")) })

	var gotPath, gotToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotToken = r.Header.Get(agentauth.Header)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"rules": []map[string]any{{"process_name": "/usr/bin/nc", "rule_type": "deny", "action": "block"}},
		})
	}))
	defer srv.Close()

	const id = "11111111-1111-1111-1111-111111111111"
	rules, err := FetchProcessBlockRules(context.Background(), srv.URL+"/", id)
	if err != nil {
		t.Fatalf("FetchProcessBlockRules: %v", err)
	}
	if gotPath != "/api/v1/process-rules/agent/"+id {
		t.Errorf("path = %q", gotPath)
	}
	if gotToken != "tok-process-rules" {
		t.Fatalf("%s = %q, want the agent's token", agentauth.Header, gotToken)
	}
	if len(rules) != 1 || rules[0].ProcessName != "/usr/bin/nc" {
		t.Errorf("rules = %+v", rules)
	}
}

// 401 は「ルール 0 本」ではなく失敗として返すこと。呼び出し元（ProcessMonitor と
// 各 OS の prevention）は失敗なら前のルールを保つが、空の成功を返すと遮断を
// 全部捨ててしまう。
func TestFetchProcessBlockRules_UnauthorizedIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"agent token required"}`))
	}))
	defer srv.Close()

	rules, err := FetchProcessBlockRules(context.Background(), srv.URL, "11111111-1111-1111-1111-111111111111")
	if err == nil {
		t.Fatalf("401 を成功として返しました (rules=%v)", rules)
	}
	if !strings.Contains(err.Error(), "401") || !strings.Contains(err.Error(), agentauth.Header) {
		t.Errorf("error = %v; 401 と %s を名指しすること", err, agentauth.Header)
	}
}

// 取得に失敗しても、ProcessMonitor は前のルールを捨てないこと。
func TestProcessMonitor_RefreshFailureKeepsPreviousRules(t *testing.T) {
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"rules": []map[string]any{{"process_name": "nc", "rule_type": "deny", "action": "block"}},
		})
	}))
	defer srv.Close()

	m := &ProcessMonitor{serverURL: srv.URL, agentID: "11111111-1111-1111-1111-111111111111"}
	if err := m.refreshRules(context.Background()); err != nil {
		t.Fatal(err)
	}
	status = http.StatusUnauthorized
	if err := m.refreshRules(context.Background()); err == nil {
		t.Fatal("401 で refreshRules が成功しました")
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.rules) != 1 {
		t.Fatalf("401 の後のルール = %d 本, want 前の 1 本", len(m.rules))
	}
}
