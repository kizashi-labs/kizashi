package detection

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// The .NET JIT's RWX pages in powershell.exe are the scanner's strongest
// structural class by design, and on the Windows measurement endpoint they were
// a sev-7 alert 4-21 times a day from SSM's own PowerShell (2026-09-30〜11-04).
// That class is kept visible but lowered and folded; everything that looks
// different from it must still alert exactly as before.
func TestMemoryJITShapedClass(t *testing.T) {
	mem := func(proc string, rwx, unbacked, yara bool, perms string) []string {
		var out []string
		for _, m := range typedFindings("memory", map[string]interface{}{
			"process_name": proc, "reason": "r", "address": "22e0d4e0000-22e0d4e2000",
			"rwx": rwx, "unbacked": unbacked, "yara_matched": yara, "perms": perms,
		}) {
			if m.RuleType != "memory" {
				continue // yara_matched also raises the agent-YARA alert; not this class
			}
			out = append(out, fmt.Sprintf("%s|%d", m.Title, m.Severity))
			if m.RuleID != "" || len(m.MITRETags) == 0 {
				t.Errorf("malformed match %+v", m)
			}
		}
		return out
	}
	jit := "[MEMORY] .NET JIT と同じ形の RWX 領域: powershell.exe|4"

	// The measured shape (ENDPOINT-02): RWX, unbacked, no YARA, powershell.exe.
	for _, proc := range []string{"powershell.exe", "PowerShell.EXE", `\powershell.exe`, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`} {
		got := mem(proc, true, true, false, "RWX")
		if len(got) != 1 || !strings.HasPrefix(got[0], "[MEMORY] .NET JIT と同じ形の RWX 領域: ") || !strings.HasSuffix(got[0], "|4") {
			t.Errorf("%s: got %v, want the JIT class at severity 4", proc, got)
		}
	}
	// Strong signals keep the old title and severity.
	for name, got := range map[string][]string{
		"YARA hit in powershell":          mem("powershell.exe", true, true, true, "RWX"),
		"RWX unbacked in another process": mem("rundll32.exe", true, true, false, "RWX"),
		"unbacked r-x in powershell":      mem("powershell.exe", false, true, false, "R-X"),
		"lookalike name":                  mem("powershell.exe.bin", true, true, false, "RWX"),
		"pwsh (not measured yet)":         mem("pwsh.exe", true, true, false, "RWX"),
	} {
		if len(got) != 1 || got[0] == jit || !strings.HasPrefix(got[0], "[MEMORY] 不審な実行メモリ領域: ") {
			t.Errorf("%s: got %v, want the original alert", name, got)
		}
		if !strings.HasSuffix(got[0], "|7") {
			t.Errorf("%s: got %v, want severity 7 (unbacked)", name, got)
		}
	}
}

// One alert per agent per day for the JIT class, and the longer window must not
// spill over onto the other memory alerts (they use a different title, so a
// different key).
func TestMemoryJITShapedDedupWindow(t *testing.T) {
	e := &Engine{alertDedup: make(map[string]time.Time)}
	jitKey := "agent-1\x00[MEMORY] .NET JIT と同じ形の RWX 領域: powershell.exe"
	if e.isDuplicateAlertWithin(jitKey, managedRuntimeJITDedupWindow) {
		t.Fatal("first JIT-shaped alert reported as duplicate")
	}
	e.alertDedup[jitKey] = time.Now().Add(-6 * time.Hour) // a later process the same day
	if !e.isDuplicateAlertWithin(jitKey, managedRuntimeJITDedupWindow) {
		t.Error("JIT-shaped alert 6h later was not folded")
	}
	e.alertDedup[jitKey] = time.Now().Add(-25 * time.Hour)
	if e.isDuplicateAlertWithin(jitKey, managedRuntimeJITDedupWindow) {
		t.Error("JIT-shaped alert the next day was folded")
	}
	strongKey := "agent-1\x00[MEMORY] 不審な実行メモリ領域: powershell.exe"
	if e.isDuplicateAlert(strongKey) {
		t.Error("a strong memory alert was folded by the JIT class")
	}
	if got := managedRuntimeJITDedupWindow; got != 24*time.Hour {
		t.Errorf("window = %v", got)
	}
}

// File-backed RWX regions are told apart by the module the agent now names:
// .NET Framework's clr.dll writing its own code joins the JIT class; a patched
// security DLL is raised under its own title; anything else, and every finding
// from an agent that does not send the module, stays the generic sev-6 alert.
func TestMemoryFileBackedRWXByModule(t *testing.T) {
	mem := func(proc, module, path string) []string {
		var out []string
		ev := map[string]interface{}{
			"process_name": proc, "reason": "r", "address": "7ff925683000-7ff925685000",
			"rwx": true, "unbacked": false, "yara_matched": false, "perms": "RWX",
		}
		if module != "" {
			ev["module"], ev["module_path"], ev["module_offset"] = module, path, "0x3000"
		}
		for _, m := range typedFindings("memory", ev) {
			if m.RuleType == "memory" {
				out = append(out, fmt.Sprintf("%s|%d", m.Title, m.Severity))
			}
		}
		return out
	}
	clr := `\Device\HarddiskVolume1\Windows\Microsoft.NET\Framework64\v4.0.30319\clr.dll`
	for _, proc := range []string{"powershell.exe", "ngentask.exe", "taskhostw.exe"} {
		got := mem(proc, "clr.dll", clr)
		if len(got) != 1 || got[0] != "[MEMORY] .NET JIT と同じ形の RWX 領域: "+proc+"|4" {
			t.Errorf("clr.dll in %s: got %v, want the JIT class at 4", proc, got)
		}
	}
	if got := mem("powershell.exe", "clr.dll", `C:\Users\Public\clr.dll`); len(got) != 1 || !strings.HasSuffix(got[0], "|6") {
		t.Errorf("clr.dll outside the Framework directory: got %v, want the generic 6", got)
	}
	for _, mod := range []string{"amsi.dll", "ntdll.dll", "KernelBase.dll"} {
		got := mem("powershell.exe", mod, `\Device\HarddiskVolume1\Windows\System32\`+mod)
		if len(got) != 1 || !strings.HasPrefix(got[0], "[MEMORY] セキュリティ関連 DLL のコード書き換え: "+mod) || !strings.HasSuffix(got[0], "|7") {
			t.Errorf("%s: got %v, want the security-DLL alert at 7", mod, got)
		}
	}
	for name, got := range map[string][]string{
		"other DLL":            mem("powershell.exe", "version.dll", `\Device\HarddiskVolume1\Windows\System32\version.dll`),
		"agent without module": mem("powershell.exe", "", ""),
	} {
		if len(got) != 1 || got[0] != "[MEMORY] 不審な実行メモリ領域: powershell.exe|6" {
			t.Errorf("%s: got %v, want the generic sev-6 alert", name, got)
		}
	}
}
