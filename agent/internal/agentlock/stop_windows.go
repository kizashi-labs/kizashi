//go:build windows

package agentlock

import (
	"golang.org/x/sys/windows"
)

// terminateProcess / killProcess は Windows ではどちらも TerminateProcess。
//
// 穏やかな停止の手段が無いわけではない（コンソールを共有していれば
// GenerateConsoleCtrlEvent が使える）が、**孤児とはコンソールを共有していない。**
// 親であるウォッチドッグが死んだ時点で、促せる筋は残っていない。
// ウォッチドッグが自分の子を畳むときも同じ結論に至っている
// (cmd/watchdog/sysproc_windows.go の gracefulStop)。
func terminateProcess(pid int) error {
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return windows.TerminateProcess(h, 1)
}

func killProcess(pid int) error {
	return terminateProcess(pid)
}
