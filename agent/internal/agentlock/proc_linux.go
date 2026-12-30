//go:build linux

package agentlock

import (
	"fmt"
	"os"
)

// ProcessImage は /proc/<pid>/exe の指す先を返す。
// 実体が入れ替え済みだと末尾に " (deleted)" が付くが、SameImage が落とす。
func ProcessImage(pid int) (string, error) {
	if pid <= 0 {
		return "", ErrImageUnavailable
	}
	p, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrImageUnavailable, err)
	}
	return p, nil
}
