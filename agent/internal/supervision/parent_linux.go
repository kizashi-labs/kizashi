//go:build linux

package supervision

import (
	"fmt"
	"os"
	"strings"
)

// parentName は /proc/<pid>/exe の指す先を返す。読めなければ（別ユーザーの
// プロセスを非 root で見た場合など）comm に落とす。
func parentName(pid int) (string, error) {
	if pid <= 0 {
		return "", fmt.Errorf("PID %d は調べられません", pid)
	}
	if exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); err == nil {
		// 入れ替え後の旧実体は " (deleted)" が付く。名前の判定には要らない。
		return strings.TrimSuffix(exe, " (deleted)"), nil
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid)) // #nosec G304 -- /proc の固定形
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}
