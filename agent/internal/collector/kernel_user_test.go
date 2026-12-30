package collector

import "testing"

func TestUsernameFromKernelUserSID(t *testing.T) {
	resolve := func(s string) (string, bool) {
		if s == "S-1-5-18" {
			return `NT AUTHORITY\SYSTEM`, true
		}
		return "", false
	}
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		// 実測した形（2026-11-24、NT Kernel Logger を TDH で整形したもの）
		{`\\NT AUTHORITY\SYSTEM`, `NT AUTHORITY\SYSTEM`, true},
		{`\\NT AUTHORITY\LOCAL SERVICE`, `NT AUTHORITY\LOCAL SERVICE`, true},
		{`\\WIN-ENDPOINT-01\Administrator`, `WIN-ENDPOINT-01\Administrator`, true},
		{`\\Window Manager\DWM-1`, `Window Manager\DWM-1`, true},
		// SID 文字列で届いたら自分で引く
		{"S-1-5-18", `NT AUTHORITY\SYSTEM`, true},
		{"S-1-5-21-1-2-3-1001", "", false}, // 引けない SID は埋めない
		// 測っていない形は「不明」
		{"", "", false},
		{"   ", "", false},
		{`NT AUTHORITY\SYSTEM`, "", false},
		{`\SYSTEM`, "", false},
		{`\\SYSTEM`, "", false},
		{`\\\SYSTEM`, "", false},
		{`\\NT AUTHORITY\`, "", false},
		{`\\a\b\c`, "", false},
		{"0", "", false},
	}
	for _, c := range cases {
		got, ok := UsernameFromKernelUserSID(c.in, resolve)
		if got != c.want || ok != c.ok {
			t.Errorf("UsernameFromKernelUserSID(%q) = (%q, %v), want (%q, %v)", c.in, got, ok, c.want, c.ok)
		}
	}
	if _, ok := UsernameFromKernelUserSID("S-1-5-18", nil); ok {
		t.Error("resolve が nil なのに ok")
	}
}

func TestCompleteUserFromKernelKeepsTokenValue(t *testing.T) {
	evt := &ProcessEvent{Username: `HOST\alice`}
	CompleteUserFromKernel(evt, `\\NT AUTHORITY\SYSTEM`, nil)
	if evt.Username != `HOST\alice` {
		t.Fatalf("トークンから読んだ値を上書きした: %q", evt.Username)
	}
	evt = &ProcessEvent{}
	CompleteUserFromKernel(evt, `\\NT AUTHORITY\SYSTEM`, nil)
	if evt.Username != `NT AUTHORITY\SYSTEM` {
		t.Fatalf("空のときに補っていない: %q", evt.Username)
	}
	CompleteUserFromKernel(nil, `\x\y`, nil) // panic しない
}
