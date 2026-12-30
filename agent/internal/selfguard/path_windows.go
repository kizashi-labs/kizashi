//go:build windows

package selfguard

import (
	"fmt"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// processPath returns the full path of pid's executable.
//
// PROCESS_QUERY_LIMITED_INFORMATION だけを要求する。パスを引くのに他の権限は
// 要らないので、取れてしまう権限を握らない。
func processPath(pid int) (string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return "", fmt.Errorf("OpenProcess(pid=%d): %w", pid, err)
	}
	defer windows.CloseHandle(h)

	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return "", fmt.Errorf("QueryFullProcessImageName(pid=%d): %w", pid, err)
	}
	p := windows.UTF16ToString(buf[:n])
	// **8.3 短縮名を長い名前に直してから返す。** QueryFullProcessImageName は
	// プロセスを起動したときのパスをそのまま返すので、短縮名経由で起動されて
	// いれば `C:\Users\RUNNER~1\...` が返る。比べる相手（os.Executable、
	// EDR_WATCHDOG_PATH）は解決後の長い名前なので、直さないと本物の
	// エージェント・ウォッチドッグを別物と読み、保護を外す。2026-10-01 の
	// Windows CI で実際に 5 本がこれで落ちた（#1388）。
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	return p, nil
}
