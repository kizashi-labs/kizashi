package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// server.grpc_address は "ホスト:ポート"。空は未設定として通す。
func TestValidateGRPCAddress(t *testing.T) {
	ok := []string{"", "  ", "127.0.0.1:9091", "ingest.example.com:9091", "[::1]:9091"}
	for _, a := range ok {
		if err := validateGRPCAddress(a); err != nil {
			t.Errorf("%q を断りました: %v", a, err)
		}
	}
	// scheme 付きは断る。gRPC の dial は "dns:" などを名前解決の指定として読むので、
	// url と同じ書き方を黙って通すと別の先へ向く。
	ng := []string{
		"https://ingest.example.com:9091",
		"ingest.example.com",
		"ingest.example.com:",
		":9091",
		"ingest.example.com:0",
		"ingest.example.com:70000",
		"ingest.example.com:grpc",
		"ingest.example.com:9091/path",
	}
	for _, a := range ng {
		if err := validateGRPCAddress(a); err == nil {
			t.Errorf("%q を受け付けました", a)
		}
	}
}

// 設定ファイルから読める。書かなければ空のまま（＝従来の送り先）。
func TestLoad_GRPCAddress(t *testing.T) {
	write := func(t *testing.T, server string) *Manager {
		t.Helper()
		p := filepath.Join(t.TempDir(), "agent.toml")
		body := "[agent]\nid = \"a1\"\n\n[server]\nurl = \"https://203-0-113-10.nip.io\"\n" + server
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return NewManager(p)
	}

	m := write(t, "")
	if err := m.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := m.Get().Server.GRPCAddress; got != "" {
		t.Errorf("書いていないのに grpc_address = %q", got)
	}

	m = write(t, "grpc_address = \"127.0.0.1:9091\"\n")
	if err := m.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := m.Get().Server.GRPCAddress; got != "127.0.0.1:9091" {
		t.Errorf("grpc_address = %q; 127.0.0.1:9091 であるべき", got)
	}
	if got := m.Get().Server.URL; got != "https://203-0-113-10.nip.io" {
		t.Errorf("url が変わりました: %q", got)
	}

	m = write(t, "grpc_address = \"https://127.0.0.1:9091\"\n")
	err := m.Load()
	if err == nil || !strings.Contains(err.Error(), "grpc_address") {
		t.Errorf("scheme 付きの grpc_address を読み込みました（err=%v）", err)
	}
}
