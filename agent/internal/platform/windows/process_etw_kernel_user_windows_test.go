//go:build windows

package windows

import (
	"testing"

	"github.com/edr-platform/agent/internal/collector"
	etw "github.com/edr-platform/agent/internal/platform/windows/etw"
)

// すぐ終わったプロセス（トークンを開けない）でも、カーネルの ProcessStart に載った
// UserSID から利用者名が埋まること。値の形は 2026-11-24 に NT Kernel Logger から
// 実測した `\\DOMAIN\user`（collector.UsernameFromKernelUserSID の注記）。
func TestKernelProcessStartFillsUsernameFromUserSID(t *testing.T) {
	out := make(chan collector.ProcessEvent, 1)
	c := &ETWProcessCollector{out: out}
	e := &etw.Event{EventData: map[string]string{
		// 実在しない PID。OpenProcess が失敗する＝終わった短命プロセスと同じ状態。
		"ProcessId":     "0x7FFFFFFC",
		"ParentId":      "4",
		"ImageFileName": "powershell.exe",
		"CommandLine":   `"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command exit`,
		"UserSID":       `\\NT AUTHORITY\SYSTEM`,
	}}
	e.System.Opcode.Value = kpOpcodeStart
	c.handleKernelProcessEvent(e)

	select {
	case evt := <-out:
		if evt.Username != `NT AUTHORITY\SYSTEM` {
			t.Fatalf("Username=%q, want %q（トークンを開けないときは UserSID から補う）", evt.Username, `NT AUTHORITY\SYSTEM`)
		}
	default:
		t.Fatal("開始イベントが送られなかった")
	}
}

// UserSID が無い・解釈できない形なら空のまま（空は「不明」。推測で埋めない）。
func TestKernelProcessStartLeavesUsernameEmptyWithoutUserSID(t *testing.T) {
	for _, v := range []string{"", "garbage", `\\NOSEP`} {
		out := make(chan collector.ProcessEvent, 1)
		c := &ETWProcessCollector{out: out}
		e := &etw.Event{EventData: map[string]string{
			"ProcessId":   "0x7FFFFFF8",
			"CommandLine": "x.exe",
		}}
		if v != "" {
			e.EventData["UserSID"] = v
		}
		e.System.Opcode.Value = kpOpcodeStart
		c.handleKernelProcessEvent(e)
		if evt := <-out; evt.Username != "" {
			t.Errorf("UserSID=%q で Username=%q（空のままであるべき）", v, evt.Username)
		}
	}
}
