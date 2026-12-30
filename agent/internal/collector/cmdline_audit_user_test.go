package collector

import (
	"strings"
	"testing"
	"time"
)

// 2026-11-08 に ENDPOINT-02 の Security ログから取った 4688 の EventData をそのまま写したもの。
// 新しいプロセスが起動した側と同じ利用者で動くので、Target は S-1-0-0 / "-"。
const real4688Netsh = `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>` +
	`<System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4688</EventID></System><EventData>` +
	`<Data Name='SubjectUserSid'>S-1-5-18</Data>` +
	`<Data Name='SubjectUserName'>WIN-ENDPOINT-02$</Data>` +
	`<Data Name='SubjectDomainName'>WORKGROUP</Data>` +
	`<Data Name='SubjectLogonId'>0x3e7</Data>` +
	`<Data Name='NewProcessId'>0x1568</Data>` +
	`<Data Name='NewProcessName'>C:\Windows\System32\netsh.exe</Data>` +
	`<Data Name='TokenElevationType'>%%1936</Data>` +
	`<Data Name='ProcessId'>0x1248</Data>` +
	`<Data Name='CommandLine'>netsh advfirewall firewall show rule name=all</Data>` +
	`<Data Name='TargetUserSid'>S-1-0-0</Data>` +
	`<Data Name='TargetUserName'>-</Data>` +
	`<Data Name='TargetDomainName'>-</Data>` +
	`<Data Name='TargetLogonId'>0x0</Data>` +
	`<Data Name='ParentProcessName'>C:\ProgramData\EDRAgent\bin\edr-agent.exe</Data>` +
	`<Data Name='MandatoryLabel'>S-1-16-16384</Data>` +
	`</EventData></Event>`

func TestParse4688UserSID(t *testing.T) {
	// ふだん（Target が S-1-0-0）は起動した側（Subject）の SID。
	pid, cmd, sid, ok := ParseProcessCreation4688Detail(real4688Netsh)
	if !ok || pid != 0x1568 || cmd != "netsh advfirewall firewall show rule name=all" || sid != "S-1-5-18" {
		t.Fatalf("実物の 4688: ok=%v pid=%#x cmd=%q sid=%q（want S-1-5-18）", ok, pid, cmd, sid)
	}
	// runas などで別の利用者で動くときは Target の SID。
	runas := replaceOnce(real4688Netsh, "<Data Name='TargetUserSid'>S-1-0-0</Data>",
		"<Data Name='TargetUserSid'>S-1-5-21-1-2-3-1001</Data>")
	if _, _, sid, _ := ParseProcessCreation4688Detail(runas); sid != "S-1-5-21-1-2-3-1001" {
		t.Errorf("Target が埋まっているのに sid=%q", sid)
	}
	// 旧の ParseProcessCreation4688 は変わらない。
	if p, c, ok := ParseProcessCreation4688(real4688Netsh); !ok || p != 0x1568 || c == "" {
		t.Error("ParseProcessCreation4688 の振る舞いが変わった")
	}
}

func TestCompleteUserFromAudit(t *testing.T) {
	now := time.Date(2026, 11, 8, 0, 0, 0, 0, time.UTC)
	a := NewCmdlineAudit()
	a.now = func() time.Time { return now }
	pid, cmd, sid, _ := ParseProcessCreation4688Detail(real4688Netsh)
	a.PutWithSID(pid, cmd, sid)
	resolve := func(s string) (string, bool) {
		if s == "S-1-5-18" {
			return `NT AUTHORITY\SYSTEM`, true
		}
		return "", false
	}

	// トークンを開く前に消えた netsh（利用者名が空）を補う。
	evt := ProcessEvent{PID: 0x1568, CommandLine: "netsh advfirewall firewall show rule name=all"}
	CompleteUserFromAudit(&evt, a, resolve)
	if evt.Username != `NT AUTHORITY\SYSTEM` {
		t.Errorf("Username=%q, want %q", evt.Username, `NT AUTHORITY`+string(rune(92))+`SYSTEM`)
	}

	// 既にある利用者名は上書きしない（トークンから読めた方が正）。
	evt = ProcessEvent{PID: 0x1568, CommandLine: "netsh advfirewall firewall show rule name=all", Username: `WORKGROUP\alice`}
	CompleteUserFromAudit(&evt, a, resolve)
	if evt.Username != `WORKGROUP\alice` {
		t.Errorf("既にある利用者名を上書きした: %q", evt.Username)
	}

	// pid の使い回し（コマンドラインが違う）には付けない。
	evt = ProcessEvent{PID: 0x1568, CommandLine: "calc.exe"}
	CompleteUserFromAudit(&evt, a, resolve)
	if evt.Username != "" {
		t.Errorf("別のプロセスに利用者名を付けた: %q", evt.Username)
	}

	// 切れていない全文が 4688 の全文の先頭にすぎない（使い回された pid の別プロセス）なら付けない。
	evt = ProcessEvent{PID: 0x1568, CommandLine: "netsh advfirewall"}
	CompleteUserFromAudit(&evt, a, resolve)
	if evt.Username != "" {
		t.Errorf("切れていないコマンドラインの前方一致で利用者名を付けた: %q", evt.Username)
	}

	// 512 で切れた（かもしれない）コマンドラインなら前方一致で補う。
	long := "powershell.exe -NoProfile -Command " + strings.Repeat("x", 600)
	a.PutWithSID(0x2000, long, "S-1-5-18")
	evt = ProcessEvent{PID: 0x2000, CommandLine: long[:512]}
	CompleteUserFromAudit(&evt, a, resolve)
	if evt.Username == "" {
		t.Error("512 で切れたコマンドラインの前方一致で補えていない")
	}

	// 古い記録（TTL 超え）は使わない。
	now = now.Add(cmdlineAuditTTL + time.Second)
	evt = ProcessEvent{PID: 0x1568, CommandLine: "netsh advfirewall firewall show rule name=all"}
	CompleteUserFromAudit(&evt, a, resolve)
	if evt.Username != "" {
		t.Errorf("TTL を過ぎた記録で利用者名を付けた: %q", evt.Username)
	}
}

func replaceOnce(s, old, new string) string {
	for i := 0; i+len(old) <= len(s); i++ {
		if s[i:i+len(old)] == old {
			return s[:i] + new + s[i+len(old):]
		}
	}
	return s
}
