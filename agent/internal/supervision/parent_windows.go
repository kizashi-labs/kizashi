//go:build windows

package supervision

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// parentName はプロセスのスナップショットから pid の実行ファイル名を引く。
//
// Windows は親が終了しても子を付け替えないので、os.Getppid() は**もう居ない**
// 親の PID を返しうる（しかも再利用されうる）。見つからなければ error を返し、
// 呼び出し側は PID の一致だけで判定する。
func parentName(pid int) (string, error) {
	if pid <= 0 {
		return "", fmt.Errorf("PID %d は調べられません", pid)
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(snap) //nolint:errcheck

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	for err = windows.Process32First(snap, &pe); err == nil; err = windows.Process32Next(snap, &pe) {
		if int(pe.ProcessID) == pid {
			return windows.UTF16ToString(pe.ExeFile[:]), nil
		}
	}
	return "", fmt.Errorf("PID %d のプロセスが見つかりません", pid)
}
