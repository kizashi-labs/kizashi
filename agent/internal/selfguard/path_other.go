//go:build !windows

package selfguard

import (
	"fmt"
	"os"
)

// processPath returns the full path of pid's executable via /proc (Linux).
// Where there is no /proc (macOS) it fails, and Target is left with its PID
// checks.
func processPath(pid int) (string, error) {
	return os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
}
