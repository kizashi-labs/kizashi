package geoblock

import (
	"net/netip"
	"testing"
	"time"
)

func snapWith(enabled, enforce bool, mode string, countries map[string]string, exc ...Exception) Snapshot {
	s := Snapshot{Config: Config{Enabled: enabled, Enforce: enforce, Mode: mode}}
	for code, action := range countries {
		s.Countries = append(s.Countries, CountryRule{ID: code, CountryCode: code, Action: action})
	}
	s.Exceptions = exc
	return s
}

func TestDecide(t *testing.T) {
	now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	past := now.Add(-time.Hour)
	ip := netip.MustParseAddr("203.0.113.9")
	for _, c := range []struct {
		name      string
		snap      Snapshot
		country   string
		wantMatch bool
		wantBlock bool
	}{
		{"無効なら通す", snapWith(false, true, ModeBlockListed, map[string]string{"CN": "block"}), "CN", false, false},
		{"遮断する国は止める", snapWith(true, true, ModeBlockListed, map[string]string{"CN": "block"}), "CN", true, true},
		{"記録だけなら当たっても通す", snapWith(true, false, ModeBlockListed, map[string]string{"CN": "block"}), "CN", true, false},
		{"載っていない国は通す", snapWith(true, true, ModeBlockListed, map[string]string{"CN": "block"}), "JP", false, false},
		{"block_listed では allow の国は止めない", snapWith(true, true, ModeBlockListed, map[string]string{"CN": "allow"}), "CN", false, false},
		{"allow_listed は許可した国を通す", snapWith(true, true, ModeAllowListed, map[string]string{"JP": "allow"}), "JP", false, false},
		{"allow_listed は許可していない国を止める", snapWith(true, true, ModeAllowListed, map[string]string{"JP": "allow"}), "US", true, true},
		{"allow_listed で block の国も止める", snapWith(true, true, ModeAllowListed, map[string]string{"JP": "allow", "US": "block"}), "US", true, true},
		{"国が分からなければ通す (XX)", snapWith(true, true, ModeAllowListed, map[string]string{"JP": "allow"}), "XX", false, false},
		{"国が分からなければ通す (INT)", snapWith(true, true, ModeAllowListed, map[string]string{"JP": "allow"}), "INT", false, false},
		{"国が分からなければ通す (空)", snapWith(true, true, ModeAllowListed, map[string]string{"JP": "allow"}), "", false, false},
		{"always_allow は遮断する国でも通す",
			snapWith(true, true, ModeBlockListed, map[string]string{"CN": "block"},
				Exception{CIDR: "203.0.113.0/24", BypassType: BypassAlwaysAllow}), "CN", false, false},
		{"always_allow は always_block より先",
			snapWith(true, true, ModeBlockListed, nil,
				Exception{CIDR: "203.0.113.0/24", BypassType: BypassAlwaysBlock},
				Exception{CIDR: "203.0.113.9/32", BypassType: BypassAlwaysAllow}), "JP", false, false},
		{"always_block は国に関係なく止める",
			snapWith(true, true, ModeBlockListed, nil,
				Exception{CIDR: "203.0.113.0/24", BypassType: BypassAlwaysBlock}), "JP", true, true},
		{"always_block は国が分からなくても止める",
			snapWith(true, true, ModeBlockListed, nil,
				Exception{CIDR: "203.0.113.0/24", BypassType: BypassAlwaysBlock}), "XX", true, true},
		{"期限切れの例外は効かない",
			snapWith(true, true, ModeBlockListed, map[string]string{"CN": "block"},
				Exception{CIDR: "203.0.113.0/24", BypassType: BypassAlwaysAllow, ExpiresAt: &past}), "CN", true, true},
		{"範囲の外の例外は効かない",
			snapWith(true, true, ModeBlockListed, map[string]string{"CN": "block"},
				Exception{CIDR: "198.51.100.0/24", BypassType: BypassAlwaysAllow}), "CN", true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			v := c.snap.Decide(ip, c.country, now)
			if v.Match != c.wantMatch || v.Block != c.wantBlock {
				t.Fatalf("Match=%v Block=%v（%s）、want Match=%v Block=%v", v.Match, v.Block, v.Reason, c.wantMatch, c.wantBlock)
			}
		})
	}
}

func TestDecideIPv4MappedIPv6HitsV4Exception(t *testing.T) {
	s := snapWith(true, true, ModeBlockListed, map[string]string{"CN": "block"},
		Exception{CIDR: "203.0.113.0/24", BypassType: BypassAlwaysAllow})
	v := s.Decide(netip.MustParseAddr("::ffff:203.0.113.9"), "CN", time.Now())
	if v.Block {
		t.Fatalf("IPv4 射影の IPv6 で例外が当たっていません: %s", v.Reason)
	}
}

func TestProblemAllowListedWithoutAllow(t *testing.T) {
	if p := snapWith(true, false, ModeAllowListed, map[string]string{"CN": "block"}).Problem(); p == "" {
		t.Fatal("許可する国が無い allow_listed を有効にできてしまいます")
	}
	if p := snapWith(false, false, ModeAllowListed, nil).Problem(); p != "" {
		t.Fatalf("無効なら問題にしない: %s", p)
	}
	if p := snapWith(true, true, ModeAllowListed, map[string]string{"JP": "allow"}).Problem(); p != "" {
		t.Fatalf("許可する国があれば問題にしない: %s", p)
	}
}

func TestNormalizeCIDR(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.5":     "203.0.113.5/32",
		"203.0.113.77/24": "203.0.113.0/24",
		" 10.0.0.0/8 ":    "10.0.0.0/8",
		"2001:db8::1":     "2001:db8::1/128",
		"2001:db8::/32":   "2001:db8::/32",
		"::ffff:1.2.3.4":  "1.2.3.4/32",
	} {
		got, err := NormalizeCIDR(in)
		if err != nil || got != want {
			t.Errorf("NormalizeCIDR(%q) = %q,%v want %q", in, got, err, want)
		}
	}
	if got, err := NormalizeCIDR("::ffff:192.0.2.0/120"); err != nil || got != "192.0.2.0/24" {
		t.Errorf("射影アドレスの範囲: %q,%v want 192.0.2.0/24", got, err)
	}
	// /96 より広い射影は IPv4 に直せない（前は "invalid Prefix" を素通しして DB で 500）。
	for _, bad := range []string{"", "nope", "1.2.3.4/33", "300.1.1.1", "::ffff:192.0.2.1/80"} {
		if _, err := NormalizeCIDR(bad); err == nil {
			t.Errorf("NormalizeCIDR(%q) を受けてしまいます", bad)
		}
	}
}

func TestValidCountryCode(t *testing.T) {
	for _, ok := range []string{"JP", "US", "CN"} {
		if !ValidCountryCode(ok) {
			t.Errorf("%s を受けません", ok)
		}
	}
	for _, bad := range []string{"", "jp", "JPN", "J1", "XX", "ZZ"} {
		if ValidCountryCode(bad) {
			t.Errorf("%q を受けてしまいます", bad)
		}
	}
}
