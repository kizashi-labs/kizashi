package agentauth

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestSaveThenInitRoundTrip(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "agent.toml")
	if err := Init(cfg); err != nil {
		t.Fatalf("Init (no file): %v", err)
	}
	if Token() != "" {
		t.Fatalf("ファイルが無いのに秘密値を持っている: %q", Token())
	}
	if err := Save("tok-1"); err != nil {
		t.Fatalf("Save: %v", err)
	}
	st, err := os.Stat(PathFor(cfg))
	if err != nil {
		t.Fatalf("保存先が無い: %v", err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Errorf("権限が %v (0600 のはず)", st.Mode().Perm())
	}
	// 再起動を模す: 読み直しても同じ値。
	if err := Init(cfg); err != nil || Token() != "tok-1" {
		t.Fatalf("読み直し: %q %v", Token(), err)
	}
	req := httptest.NewRequest("POST", "http://edr/api/v1/agents/x/heartbeat", nil)
	Apply(req)
	if got := req.Header.Get(Header); got != "tok-1" {
		t.Errorf("ヘッダに載らない: %q", got)
	}
}

func TestApplyWithoutTokenSendsNoHeader(t *testing.T) {
	if err := Init(filepath.Join(t.TempDir(), "agent.toml")); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "http://edr/x", nil)
	Apply(req)
	if _, ok := req.Header[Header]; ok {
		t.Errorf("秘密値が無いのにヘッダが付いた")
	}
}
