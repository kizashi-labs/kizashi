package cert

import (
	"strings"
	"testing"
)

func TestParseTLSHosts(t *testing.T) {
	got, err := ParseTLSHosts(" EDR.Example.com, 10.0.0.5, [::1], fe80::1, *.edr.example.com, edr.example.com. ")
	if err != nil {
		t.Fatalf("valid hosts rejected: %v", err)
	}
	want := []string{"edr.example.com", "10.0.0.5", "::1", "fe80::1", "*.edr.example.com", "edr.example.com"}
	if len(got) != len(want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("host %d = %q, want %q", i, got[i], want[i])
		}
	}

	for _, bad := range []string{
		"edr.example.com:9091",
		"10.0.0.5:9091",
		"[::1]:9091",
		"[::1",
		"[10.0.0.5]",
		"https://edr.example.com",
		"edr_example.com",
		"-edr.example.com",
		"edr..example.com",
		"*.com",
		"edr.example.com/path",
	} {
		if _, err := ParseTLSHosts("ok.example.com," + bad); err == nil {
			t.Errorf("%q accepted; it cannot match any agent's hostname check", bad)
		} else if !strings.Contains(err.Error(), bad) {
			t.Errorf("%q: error does not name the item: %v", bad, err)
		}
	}
}
