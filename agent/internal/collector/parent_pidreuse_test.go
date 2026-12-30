package collector

import "testing"

// 実測 (2026-10-28、WIN-ENDPOINT-01) の形を写す: 以前 WmiPrvSE.exe が使っていた pid 5636 を、
// ssm-document-worker.exe が使い回して起動し、その子の PowerShell を起こした。
// 記録が置き換わらないと、子の親が WmiPrvSE.exe になり WMI 系の規則（重大度 8）を鳴らす。
func TestFillReplacesReusedPIDOnCreate(t *testing.T) {
	r := NewParentResolver()
	r.containerOf = nil

	const (
		wmi  = `C:\Windows\System32\wbem\WmiPrvSE.exe`
		ssm  = `C:\Program Files\Amazon\SSM\ssm-document-worker.exe`
		pwsh = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	)

	// 古いプロセス（pid 5636 = WmiPrvSE）が生まれ、子を作り、終わる。
	r.Fill(&ProcessEvent{PID: 5636, PPID: 900, ProcessName: "WmiPrvSE.exe", ImagePath: wmi, Action: "create"})
	old := &ProcessEvent{PID: 7000, PPID: 5636, ProcessName: "powershell.exe", ImagePath: pwsh, Action: "create"}
	r.Fill(old)
	if old.ParentImage != wmi {
		t.Fatalf("前提: 古い子の親は WmiPrvSE のはず: %q", old.ParentImage)
	}
	r.Fill(&ProcessEvent{PID: 5636, PPID: 900, ProcessName: "WmiPrvSE.exe", ImagePath: wmi, Action: "terminate"})

	// 同じ pid で ssm-document-worker が起動し、子の PowerShell を起こす。
	r.Fill(&ProcessEvent{PID: 5636, PPID: 1200, ProcessName: "ssm-document-worker.exe", ImagePath: ssm, Action: "create"})
	child := &ProcessEvent{PID: 7100, PPID: 5636, ProcessName: "powershell.exe", ImagePath: pwsh, Action: "create"}
	r.Fill(child)

	if child.ParentImage != ssm {
		t.Errorf("pid の使い回しで親を取り違えた: ParentImage = %q（want %q）", child.ParentImage, ssm)
	}
	if child.ParentName != "ssm-document-worker.exe" {
		t.Errorf("ParentName = %q", child.ParentName)
	}
	if len(child.AncestorImages) == 0 || child.AncestorImages[0] != ssm {
		t.Errorf("系統の先頭が新しい親でない: %v", child.AncestorImages)
	}
}

// 終了イベントは同じプロセスの話なので、記録を置き換えない（別の名前を名乗る終了イベントで
// 記録を壊さない）。
func TestFillTerminateDoesNotReplace(t *testing.T) {
	r := NewParentResolver()
	r.containerOf = nil
	r.Fill(&ProcessEvent{PID: 42, PPID: 1, ProcessName: "a.exe", ImagePath: `C:\a.exe`, Action: "create"})
	r.Fill(&ProcessEvent{PID: 42, PPID: 1, ProcessName: "b.exe", ImagePath: `C:\b.exe`, Action: "terminate"})
	if name, image := r.Resolve(42); name != "a.exe" || image != `C:\a.exe` {
		t.Errorf("終了イベントで記録が書き換わった: %q %q", name, image)
	}
}
