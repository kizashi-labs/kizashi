//go:build darwin

package agentlock

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

// ProcessImage は ps(1) から実体パスを引く。
//
// macOS には /proc が無く、proc_pidpath(2) は cgo を要求する。**エージェントは
// CGO_ENABLED=0 でクロスビルドしている**（agent/Makefile）ので、cgo に触れない
// 唯一の手段が ps になる。`-o comm=` は切り詰められない完全パスを返す。
func ProcessImage(pid int) (string, error) {
	if pid <= 0 {
		return "", ErrImageUnavailable
	}
	out, err := exec.Command("ps", "-p", strconv.Itoa(pid), "-o", "comm=").Output()
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrImageUnavailable, err)
	}
	p := strings.TrimSpace(string(out))
	if p == "" {
		return "", ErrImageUnavailable
	}
	return p, nil
}
