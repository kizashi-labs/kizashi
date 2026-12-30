package collector

import "testing"

// The Windows memory scan skips an allowlisted runtime only when its executable
// sits where only an administrator can write (or at a per-user vendor path).
// Runs on every OS: the decision is string logic.
func TestSkipWindowsMemoryScan(t *testing.T) {
	roots := newWinTrustedRoots(`C:\Program Files`, `C:\Program Files (x86)`, `C:\Program Files`, `C:\Windows`, `C:`)
	cases := []struct {
		name, image string
		want        bool
	}{
		// The runtimes, where they install: skipped as before.
		{"chrome.exe", `C:\Program Files\Google\Chrome\Application\chrome.exe`, true},
		{"msedge.exe", `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`, true},
		{"firefox.exe", `C:\Program Files\Mozilla Firefox\firefox.exe`, true},
		{"node.exe", `C:\Program Files\nodejs\node.exe`, true},
		{"java.exe", `C:\Program Files\Eclipse Adoptium\jdk-21.0.2.13-hotspot\bin\java.exe`, true},
		{"dotnet.exe", `C:\Program Files\dotnet\dotnet.exe`, true},
		{"Code.exe", `C:\Program Files\Microsoft VS Code\Code.exe`, true},
		{"powershell_ise.exe", `C:\Windows\System32\WindowsPowerShell\v1.0\powershell_ise.exe`, true},
		{"powershell_ise.exe", `C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell_ise.exe`, true},
		// Case, '/' and the long-path prefix do not change the location.
		{"CHROME.EXE", `c:\program files\google\chrome\application\CHROME.EXE`, true},
		{"chrome.exe", `\\?\C:\Program Files\Google\Chrome\Application\chrome.exe`, true},
		{"chrome.exe", `C:/Program Files/Google/Chrome/Application/chrome.exe`, true},
		// Per-user installs at the vendor's own path.
		{"chrome.exe", `C:\Users\alice\AppData\Local\Google\Chrome\Application\chrome.exe`, true},
		{"Code.exe", `C:\Users\alice\AppData\Local\Programs\Microsoft VS Code\Code.exe`, true},
		{"firefox.exe", `C:\Users\alice\AppData\Local\Mozilla Firefox\firefox.exe`, true},

		// The evasion: a runtime's name on a file the user dropped. Scanned.
		{"chrome.exe", `C:\Users\alice\AppData\Local\Temp\chrome.exe`, false},
		{"chrome.exe", `C:\Users\alice\Downloads\chrome.exe`, false},
		{"node.exe", `C:\Users\alice\Desktop\node.exe`, false},
		{"java.exe", `C:\Windows\Temp\java.exe`, false},
		{"msedge.exe", `C:\ProgramData\msedge.exe`, false},
		{"dotnet.exe", `C:\Users\Public\dotnet.exe`, false},
		{"powershell_ise.exe", `C:\Windows\Tasks\powershell_ise.exe`, false},
		// Below %SystemRoot% only the exact runtime directory counts.
		{"powershell_ise.exe", `C:\Windows\System32\spool\drivers\color\powershell_ise.exe`, false},
		{"powershell_ise.exe", `C:\Windows\System32\WindowsPowerShell\v1.0\x\powershell_ise.exe`, false},
		{"powershell_ise.exe", `C:\Windows\powershell_ise.exe`, false},
		// A per-user vendor path in a profile everyone can write, or nested.
		{"chrome.exe", `C:\Users\Public\AppData\Local\Google\Chrome\Application\chrome.exe`, false},
		{"chrome.exe", `C:\Users\alice\x\AppData\Local\Google\Chrome\Application\chrome.exe`, false},
		{"chrome.exe", `C:\Users\alice\AppData\Local\Temp\Google\Chrome\Application\chrome.exe`, false},
		{"node.exe", `C:\Users\alice\AppData\Local\Programs\Microsoft VS Code\node.exe`, false},
		// A look-alike of a trusted root is not that root.
		{"chrome.exe", `C:\Program Files Evil\chrome.exe`, false},
		{"chrome.exe", `C:\Program Files\..\Users\alice\chrome.exe`, false},
		{"chrome.exe", `D:\Program Files\Google\Chrome\Application\chrome.exe`, false},
		{"chrome.exe", `\\fileserver\share\Program Files\chrome.exe`, false},
		{"chrome.exe", `\Device\HarddiskVolume3\Program Files\chrome.exe`, false},
		// The file must be the runtime too, not only the snapshot name.
		{"chrome.exe", `C:\Program Files\Evil\payload.exe`, false},
		{"chrome.exe", `C:\Program Files\Google\Chrome\Application\chrome.exe.bak`, false},
		// isMemoryScanAllowlisted also matches the first word (for Linux's
		// "next-server (v") and extension-less Linux names; on Windows the
		// file name itself must be the runtime, so neither trap passes even in
		// Program Files. Found by the parallel work in #2538.
		{"node payload.exe", `C:\Program Files\x\node payload.exe`, false},
		{"chrome x.exe", `C:\Program Files\x\chrome x.exe`, false},
		{"chrome", `C:\Program Files\x\chrome`, false},
		{"next-server", `C:\Program Files\x\next-server`, false},
		// Unreadable path: no evidence it is the runtime.
		{"chrome.exe", ``, false},
		{"chrome.exe", `chrome.exe`, false},
		// Not a runtime by name: scanned wherever it is.
		{"svchost.exe", `C:\Windows\System32\svchost.exe`, false},
		{"notepad.exe", `C:\Program Files\notepad.exe`, false},
	}
	for _, tc := range cases {
		if got := skipWindowsMemoryScan(tc.name, tc.image, roots); got != tc.want {
			t.Errorf("skipWindowsMemoryScan(%q, %q) = %v, want %v", tc.name, tc.image, got, tc.want)
		}
	}
}

// The roots come from the environment; another drive or an unset variable must
// not make the trusted set wider than the admin-only directories.
func TestNewWinTrustedRoots(t *testing.T) {
	r := newWinTrustedRoots(`D:\Program Files\`, ``, ``, `D:\WINDOWS`, `D:`)
	if !skipWindowsMemoryScan("node.exe", `D:\Program Files\nodejs\node.exe`, r) {
		t.Error("node.exe under %ProgramFiles% on D: was not skipped")
	}
	if !skipWindowsMemoryScan("powershell_ise.exe", `D:\Windows\System32\WindowsPowerShell\v1.0\powershell_ise.exe`, r) {
		t.Error("powershell_ise.exe under %SystemRoot% on D: was not skipped")
	}
	if !skipWindowsMemoryScan("chrome.exe", `D:\Users\bob\AppData\Local\Google\Chrome\Application\chrome.exe`, r) {
		t.Error("per-user chrome.exe on %SystemDrive% D: was not skipped")
	}
	// Unset ProgramFiles(x86) falls back to its default, not to "".
	if !skipWindowsMemoryScan("msedge.exe", `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`, r) {
		t.Error("the default Program Files (x86) was not used for an unset variable")
	}
	empty := newWinTrustedRoots("", "", "", "", "")
	if skipWindowsMemoryScan("chrome.exe", `C:\chrome.exe`, empty) {
		t.Error("empty environment trusted the drive root")
	}
	if !skipWindowsMemoryScan("chrome.exe", `C:\Program Files\Google\Chrome\Application\chrome.exe`, empty) {
		t.Error("empty environment lost the default Program Files")
	}
}
