//go:build windows

package collector

import (
	"path/filepath"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// lookupProcess names a live process via QueryFullProcessImageName, the same
// call the Windows process collector uses for the process's own image.
//
// PROCESS_QUERY_LIMITED_INFORMATION is deliberately the only right requested:
// it is granted for processes the agent could not otherwise open (a protected
// process, or one running as another user), and it is sufficient for the image
// path. Asking for more would fail on exactly the processes worth naming.
func lookupProcess(pid uint32) (name, image string) {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", ""
	}
	defer windows.CloseHandle(handle)

	var buf [windows.MAX_PATH]uint16
	size := uint32(windows.MAX_PATH)
	if err := windows.QueryFullProcessImageName(handle, 0, &buf[0], &size); err != nil {
		return "", ""
	}
	image = syscall.UTF16ToString(buf[:size])
	if image == "" {
		return "", ""
	}
	return filepath.Base(image), image
}

// lookupParentPID reads a live process's parent pid from a process snapshot.
//
// Windows には「この pid の親」を直接返す公開 API が無い（NtQueryInformation
// Process の ProcessBasicInformation は非公開扱い）。スナップショットを 1 度
// 走査するのが公開 API での正攻法。
//
// ★Windows の ppid は**使い回しに弱い**: 親が終了しても子の
// ParentProcessID は消えず、その pid が別プロセスに再利用されると
// **無関係なプロセスを親と名乗る**。だから系統は「まだ生きている親」に
// ついてのみ意味があり、上位の呼び出し側 (ParentResolver) は生成時に
// 観測した ppid をキャッシュして優先する。
func lookupParentPID(pid uint32) uint32 {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return 0
	}
	defer windows.CloseHandle(snapshot)

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snapshot, &entry); err != nil {
		return 0
	}
	for {
		if entry.ProcessID == pid {
			return entry.ParentProcessID
		}
		if err := windows.Process32Next(snapshot, &entry); err != nil {
			return 0
		}
	}
}
