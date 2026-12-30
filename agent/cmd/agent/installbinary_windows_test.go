//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

// sc qc の BINARY_PATH_NAME の形（引用符付き・空白を含む置き場）から、
// 入れ替え先と設定ファイルを取り出せること。
func TestUnitFromServiceReadsBinaryPathName(t *testing.T) {
	for _, tc := range []struct {
		name, bin, wantTarget, wantConfig string
	}{
		{
			name:       "サーバのインストーラ（空白を含む）",
			bin:        `"C:\Program Files\EDR Agent\edr-watchdog.exe" --agent "C:\Program Files\EDR Agent\edr-agent.exe" --config "C:\Program Files\EDR Agent\config.toml" --pidfile "C:\Program Files\EDR Agent\edr-watchdog.pid"`,
			wantTarget: `C:\Program Files\EDR Agent\edr-agent.exe`,
			wantConfig: `C:\Program Files\EDR Agent\config.toml`,
		},
		{
			name:       "install.ps1",
			bin:        `"C:\ProgramData\EDRAgent\bin\edr-watchdog.exe" --agent "C:\ProgramData\EDRAgent\bin\edr-agent.exe" --config "C:\ProgramData\EDRAgent\agent.toml"`,
			wantTarget: `C:\ProgramData\EDRAgent\bin\edr-agent.exe`,
			wantConfig: `C:\ProgramData\EDRAgent\agent.toml`,
		},
		{
			name:       "旧構成（引用符なし）",
			bin:        `C:\ProgramData\EDRAgent\bin\edr-agent.exe --config C:\ProgramData\EDRAgent\config\config.toml`,
			wantTarget: `C:\ProgramData\EDRAgent\bin\edr-agent.exe`,
			wantConfig: `C:\ProgramData\EDRAgent\config\config.toml`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, err := unitFromService("EDRWatchdog", tc.bin, svc.Running)
			if err != nil {
				t.Fatal(err)
			}
			if !u.Loaded || !u.Active {
				t.Errorf("Loaded=%v Active=%v", u.Loaded, u.Active)
			}
			target, cfg, ok := u.Paths("windows")
			if !ok || target != tc.wantTarget || cfg != tc.wantConfig {
				t.Errorf("Paths = %q, %q, %v; want %q, %q", target, cfg, ok, tc.wantTarget, tc.wantConfig)
			}
		})
	}
	// Stopped 以外は「止める対象」（プロセスが生きていて実体を掴んでいる）。
	for st, want := range map[svc.State]bool{
		svc.Stopped: false,
		svc.Running: true, svc.StartPending: true, svc.ContinuePending: true,
		svc.StopPending: true, svc.Paused: true, svc.PausePending: true,
	} {
		if u, _ := unitFromService("EDRWatchdog", `C:\x.exe`, st); u.Active != want {
			t.Errorf("状態 %d を Active=%v と読みました", st, u.Active)
		}
	}
}

func setDACL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, info, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

func daclOf(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return sd.String()
}

// 元の実体に付いていた保護された DACL が、入れ替える写しへそのまま移ること。
// 写しは作った時点ではディレクトリから継承した権限しか持たない（icacls で見ると
// (I) だけ）。移さなければ、入れ替えでインストーラが絞った権限が消える。
func TestCopyDACLCarriesTheOriginalPermissions(t *testing.T) {
	dir := t.TempDir()
	original := filepath.Join(dir, "edr-agent.exe")
	staged := filepath.Join(dir, "edr-agent.exe.install-tmp")
	for _, p := range []string{original, staged} {
		if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// SYSTEM と Administrators だけ。Users には読み取り・実行だけ。
	const want = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)"
	setDACL(t, original, want)
	if got := daclOf(t, original); !strings.HasPrefix(got, "D:P") {
		// wine はファイルの DACL の設定を成功として返すが、何も変えない。
		t.Skipf("この環境ではファイルの DACL を設定できません（設定後も %s）", got)
	}
	t.Logf("写しの元の DACL: %s", daclOf(t, staged))

	if err := copyDACL(staged, original); err != nil {
		t.Fatalf("copyDACL: %v", err)
	}
	got := daclOf(t, staged)
	if !strings.HasPrefix(got, "D:P") {
		t.Errorf("保護されていません（継承した権限が混ざる）: %s", got)
	}
	for _, ace := range []string{"(A;;FA;;;SY)", "(A;;FA;;;BA)", "(A;;0x1200a9;;;BU)"} {
		if !strings.Contains(got, ace) {
			t.Errorf("%s が移っていません: %s", ace, got)
		}
	}
	if strings.Contains(got, "ID;") {
		t.Errorf("継承した ACE が混ざっています: %s", got)
	}
}
