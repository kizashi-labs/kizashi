package geoip

import (
	"testing"
)

// ─── Lookup ───────────────────────────────────────────────────────────────────

func TestLookup_PrivateIP_ReturnsInternal(t *testing.T) {
	l := NewLocator()
	loc := l.Lookup("192.168.1.100")
	if loc.CountryCode != "INT" {
		t.Errorf("プライベートIP: CountryCode got %q, want INT", loc.CountryCode)
	}
	if loc.Country != "Internal" {
		t.Errorf("プライベートIP: Country got %q, want Internal", loc.Country)
	}
}

func TestLookup_LoopbackIP_ReturnsInternal(t *testing.T) {
	l := NewLocator()
	loc := l.Lookup("127.0.0.1")
	if loc.CountryCode != "INT" {
		t.Errorf("ループバックIP: CountryCode got %q, want INT", loc.CountryCode)
	}
}

func TestLookup_RFC1918_10x_ReturnsInternal(t *testing.T) {
	l := NewLocator()
	loc := l.Lookup("10.0.0.1")
	if loc.CountryCode != "INT" {
		t.Errorf("10.x.x.x: CountryCode got %q, want INT", loc.CountryCode)
	}
}

func TestLookup_InvalidIP_ReturnsUnknown(t *testing.T) {
	l := NewLocator()
	loc := l.Lookup("not-an-ip")
	if loc.CountryCode != "XX" {
		t.Errorf("無効なIP: CountryCode got %q, want XX", loc.CountryCode)
	}
	if loc.Country != "Unknown" {
		t.Errorf("無効なIP: Country got %q, want Unknown", loc.Country)
	}
}

// 公開 IP の国の引き方は provider_test.go（偽の引き先で、ネットワークに依存しない）。
// 以前はここで本物の ip-api.com を引き、届かない環境では SKIP していた。

func TestLookup_ReturnsIPField(t *testing.T) {
	l := NewLocator()
	loc := l.Lookup("8.8.8.8")
	if loc.IP != "8.8.8.8" {
		t.Errorf("Location.IP: got %q, want 8.8.8.8", loc.IP)
	}
}

func TestLookup_IPv6_ReturnsUnknown(t *testing.T) {
	l := NewLocator()
	loc := l.Lookup("2001:db8::1")
	if loc.CountryCode != "XX" {
		t.Errorf("IPv6: CountryCode got %q, want XX", loc.CountryCode)
	}
}

// ─── isPrivate ────────────────────────────────────────────────────────────────

func TestIsPrivate_RFC1918_192168(t *testing.T) {
	import_net_ParseIP := func(s string) []byte {
		// helper: get v4 bytes
		return []byte{192, 168, 0, 1}
	}
	_ = import_net_ParseIP
	// Use Lookup to indirectly test isPrivate
	l := NewLocator()
	if l.Lookup("192.168.0.1").CountryCode != "INT" {
		t.Error("192.168.x.x は private であるべきです")
	}
}

func TestIsPrivate_RFC1918_172_16_to_31(t *testing.T) {
	l := NewLocator()
	for _, ip := range []string{"172.16.0.1", "172.20.0.1", "172.31.255.255"} {
		if l.Lookup(ip).CountryCode != "INT" {
			t.Errorf("%s は private であるべきです", ip)
		}
	}
}
