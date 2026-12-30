package main

import "testing"

func TestCredAccessIsAttach(t *testing.T) {
	cases := []struct {
		mode uint32
		want bool
		note string
	}{
		{0x0d, false, "READ|NOAUDIT|FSCREDS — NetworkManager が /proc を読んだ（実測）"},
		{0x09, false, "READ|FSCREDS — systemd の起動準備（実測）"},
		{0x11, false, "READ|REALCREDS"},
		{0x0a, true, "ATTACH|FSCREDS — /proc/<pid>/mem・process_vm_readv"},
		{0x12, true, "ATTACH|REALCREDS — PTRACE_ATTACH"},
	}
	for _, c := range cases {
		if got := credAccessIsAttach(c.mode); got != c.want {
			t.Errorf("credAccessIsAttach(0x%x) = %v, want %v (%s)", c.mode, got, c.want, c.note)
		}
	}
}
