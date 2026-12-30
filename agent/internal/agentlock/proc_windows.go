//go:build windows

package agentlock

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// ProcessImage は QueryFullProcessImageName で実体パスを引く。
//
// PROCESS_QUERY_LIMITED_INFORMATION は、この問いに答えられる**最も弱い権利**で
// ある。強い権利を要求すると、まさにそれが要る場面（権限の違う相手）で失敗する。
func ProcessImage(pid int) (string, error) {
	if pid <= 0 {
		return "", ErrImageUnavailable
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrImageUnavailable, err)
	}
	defer windows.CloseHandle(h)

	buf := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return "", fmt.Errorf("%w: %v", ErrImageUnavailable, err)
	}
	return windows.UTF16ToString(buf[:size]), nil
}
