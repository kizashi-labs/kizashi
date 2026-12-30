package config

import (
	"testing"
)

// scheme の無い server.url を補う (normalizeServerURL)。
//
// 2026-09-26 の検証機（ip-10-0-0-11）は server.url = "10.0.4.192" で動いていた。
// gRPC はホスト部だけを取り出すので繋がり、エージェントはオンラインに見える
// 一方、HTTP の経路はすべて `unsupported protocol scheme ""` で落ちていた。
func TestNormalizeServerURL(t *testing.T) {
	for _, c := range []struct {
		name, raw, ca, want string
		changed             bool
	}{
		{"scheme 無し・CA 無し → http", "10.0.4.192", "", "http://10.0.4.192", true},
		{"ポート付き", "10.0.4.192:8080", "", "http://10.0.4.192:8080", true},
		{"CA あり → https（登録時の規則と同じ）", "edr.example.com", "/etc/edr/ca.crt", "https://edr.example.com", true},
		{"末尾の / は落とす（パスを前置する側が / を付ける）", "10.0.4.192/", "", "http://10.0.4.192", true},
		{"http:// はそのまま", "http://203.0.113.10:8080", "", "http://203.0.113.10:8080", false},
		{"https:// はそのまま", "https://edr.example.com", "", "https://edr.example.com", false},
		{"空は触らない（validate が弾く）", "", "", "", false},
	} {
		got, changed := normalizeServerURL(c.raw, c.ca)
		if got != c.want || changed != c.changed {
			t.Errorf("%s: normalizeServerURL(%q, %q) = (%q, %v), want (%q, %v)",
				c.name, c.raw, c.ca, got, changed, c.want, c.changed)
		}
	}
}

// Load を通った設定に scheme が付いていること。補うのは読み込みの 1 か所だけで、
// 下流の十数か所は cfg.Server.URL をそのまま前置している。
func TestLoadGivesServerURLAScheme(t *testing.T) {
	path := writeTOML(t, t.TempDir(), `
[agent]
id = "agent-001"

[server]
url = "10.0.4.192"
`)
	m := NewManager(path)
	if err := m.Load(); err != nil {
		t.Fatalf("Load: %v（scheme が無いだけで起動を止めてはいけない）", err)
	}
	if got := m.Get().Server.URL; got != "http://10.0.4.192" {
		t.Errorf("Server.URL = %q, want %q", got, "http://10.0.4.192")
	}
}
