//go:build windows

package collector

import (
	"os"
	"testing"

	syswin "golang.org/x/sys/windows"
)

// TestScanSuspiciousMemoryDetectsRWXWindows allocates committed RWX private
// memory (the canonical process-injection / shellcode indicator) in the test
// process and asserts the VirtualQueryEx scanner flags it. M1-Windows hardware
// check — on a Windows host: `go test ./internal/collector/ -run Memory -v`.
func TestScanSuspiciousMemoryDetectsRWXWindows(t *testing.T) {
	addr, err := syswin.VirtualAlloc(0, 4096,
		syswin.MEM_COMMIT|syswin.MEM_RESERVE, syswin.PAGE_EXECUTE_READWRITE)
	if err != nil || addr == 0 {
		t.Skipf("RWX VirtualAlloc not permitted: %v", err)
	}
	defer syswin.VirtualFree(addr, 0, syswin.MEM_RELEASE)

	self := os.Getpid()
	var hit *MemoryFinding
	for _, f := range ScanSuspiciousMemory() {
		if f.PID == self && f.RWX {
			f := f
			hit = &f
			break
		}
	}
	if hit == nil {
		t.Fatalf("expected an RWX finding for self pid %d, got none", self)
	}
	t.Logf("detected: pid=%d perms=%s unbacked=%v addr=%s reason=%s",
		hit.PID, hit.Perms, hit.Unbacked, hit.Address, hit.Reason)
}

// TestScanProcessMemoryWindows verifies the single-process scan (used for M2
// injection correlation) flags the planted RWX region in the target pid.
func TestScanProcessMemoryWindows(t *testing.T) {
	addr, err := syswin.VirtualAlloc(0, 4096,
		syswin.MEM_COMMIT|syswin.MEM_RESERVE, syswin.PAGE_EXECUTE_READWRITE)
	if err != nil || addr == 0 {
		t.Skipf("RWX VirtualAlloc not permitted: %v", err)
	}
	defer syswin.VirtualFree(addr, 0, syswin.MEM_RELEASE)

	found := false
	for _, f := range ScanProcessMemory(os.Getpid()) {
		if f.RWX || f.Unbacked {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("ScanProcessMemory(self) did not flag the planted RWX region")
	}
}

// A page of a loaded DLL made PAGE_EXECUTE_READWRITE (the shape of a hook or an
// AMSI patch, and of .NET Framework's clr.dll writing its own code) is reported
// with the DLL's name and the offset from its image base. Nothing is written to
// the page; only its protection is changed and then restored.
func TestScanImageRWXCarriesModule(t *testing.T) {
	dll, err := syswin.LoadLibrary("version.dll")
	if err != nil {
		t.Skipf("LoadLibrary(version.dll): %v", err)
	}
	defer syswin.FreeLibrary(dll)
	page := uintptr(dll) + 0x1000 // first page after the headers: .text
	var old uint32
	if err := syswin.VirtualProtect(page, 4096, syswin.PAGE_EXECUTE_READWRITE, &old); err != nil {
		t.Skipf("VirtualProtect: %v", err)
	}
	defer func() { _ = syswin.VirtualProtect(page, 4096, old, &old) }()

	for _, f := range ScanProcessMemory(os.Getpid()) {
		if f.RWX && !f.Unbacked && f.Module == "version.dll" {
			if f.ModuleOffset != "0x1000" {
				t.Errorf("module_offset = %q, want 0x1000", f.ModuleOffset)
			}
			if f.ModulePath == "" {
				t.Error("module_path is empty")
			}
			t.Logf("detected: %s +%s (%s) reason=%s", f.Module, f.ModuleOffset, f.ModulePath, f.Reason)
			return
		}
	}
	t.Fatal("the RWX page of version.dll was not reported with its module")
}
