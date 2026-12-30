//go:build windows

package collector

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	syswin "golang.org/x/sys/windows"
)

// fakeRuntimeChildEnv makes the test binary act as a loader that was saved as
// chrome.exe in a user-writable directory and mapped an RWX region — the
// evasion the name-only allowlist let through.
const fakeRuntimeChildEnv = "EDR_MEMSCAN_FAKE_RUNTIME_CHILD"

func init() {
	if os.Getenv(fakeRuntimeChildEnv) != "1" {
		return
	}
	addr, err := syswin.VirtualAlloc(0, 64<<10,
		syswin.MEM_COMMIT|syswin.MEM_RESERVE, syswin.PAGE_EXECUTE_READWRITE)
	if err != nil || addr == 0 {
		fmt.Printf("skip VirtualAlloc: %v\n", err)
		os.Exit(0)
	}
	fmt.Printf("ok %x\n", addr)
	_, _ = io.Copy(io.Discard, os.Stdin) // hold the region until the parent closes stdin
	os.Exit(0)
}

// startFakeChrome copies the test binary to <TempDir>\chrome.exe, starts it as
// the child above and returns its pid, the address of its RWX region and the
// executable's path.
func startFakeChrome(t *testing.T) (uint32, uint64, string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	exe := filepath.Join(t.TempDir(), "chrome.exe")
	b, err := os.ReadFile(self)
	if err != nil {
		t.Skip(err)
	}
	if err := os.WriteFile(exe, b, 0o700); err != nil {
		t.Skip(err)
	}
	cmd := exec.Command(exe, "-test.run=^$")
	cmd.Env = append(os.Environ(), fakeRuntimeChildEnv+"=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Skipf("start %s: %v", exe, err) // e.g. blocked by AV
	}
	t.Cleanup(func() { _ = stdin.Close(); _ = cmd.Wait() })
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatalf("child: %v", err)
	}
	var addr uint64
	if _, err := fmt.Sscanf(line, "ok %x", &addr); err != nil {
		t.Skipf("child: %s", strings.TrimSpace(line))
	}
	return uint32(cmd.Process.Pid), addr, exe
}

func winFindingAt(findings []MemoryFinding, pid uint32, addr uint64) *MemoryFinding {
	for _, f := range findings {
		var lo, hi uint64
		if _, err := fmt.Sscanf(f.Address, "%x-%x", &lo, &hi); err != nil {
			continue
		}
		if f.PID == int(pid) && lo <= addr && addr < hi {
			f := f
			return &f
		}
	}
	return nil
}

// A file named chrome.exe in a user-writable directory is not Chrome. Its name
// used to exempt it from the whole memory scan; its path decides now.
func TestFakeRuntimeNameDoesNotSkipTheMemoryScan(t *testing.T) {
	pid, addr, exe := startFakeChrome(t)
	if got := processImagePathFn(pid); !strings.EqualFold(filepath.Base(got), "chrome.exe") {
		t.Fatalf("processImagePathFn(%d) = %q, want …\\chrome.exe", pid, got)
	}
	// Scan only the child, under the name the process snapshot gives it: the
	// whole machine takes over a minute on a busy host, and the loop that
	// decides the skip is the same either way.
	origEnum := enumProcessesFn
	enumProcessesFn = func() []winProc {
		for _, p := range origEnum() {
			if p.pid == pid {
				return []winProc{p}
			}
		}
		t.Fatalf("pid %d is not in the process snapshot", pid)
		return nil
	}
	t.Cleanup(func() { enumProcessesFn = origEnum })

	t.Run("chrome.exe in TEMP: scanned", func(t *testing.T) {
		findings, _ := scanSuspiciousMemoryStats(nil)
		if f := winFindingAt(findings, pid, addr); f == nil || !f.RWX {
			t.Fatalf("RWX region of pid %d (%s) was not reported: %+v", pid, exe, f)
		}
	})
	// The control: the same process at Chrome's install path is still
	// skipped, so the allowlist keeps doing its job for Chrome itself.
	t.Run("chrome.exe in Program Files: skipped", func(t *testing.T) {
		orig := processImagePathFn
		processImagePathFn = func(p uint32) string {
			if p == pid {
				return `C:\Program Files\Google\Chrome\Application\chrome.exe`
			}
			return orig(p)
		}
		t.Cleanup(func() { processImagePathFn = orig })
		findings, st := scanSuspiciousMemoryStats(nil)
		if f := winFindingAt(findings, pid, addr); f != nil {
			t.Fatalf("Chrome at its install path (pid %d) was scanned: %+v", pid, *f)
		}
		if st.SkippedAllowlisted == 0 {
			t.Fatal("SkippedAllowlisted = 0, want the chrome.exe child counted")
		}
	})
}
