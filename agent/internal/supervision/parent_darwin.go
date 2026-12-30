//go:build darwin

package supervision

import (
	"bytes"
	"fmt"

	"golang.org/x/sys/unix"
)

// parentName は kern.proc.pid の p_comm（先頭 16 文字）を返す。edr-watchdog は
// 収まる。
func parentName(pid int) (string, error) {
	if pid <= 0 {
		return "", fmt.Errorf("PID %d は調べられません", pid)
	}
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return "", err
	}
	comm := kp.Proc.P_comm[:]
	if i := bytes.IndexByte(comm, 0); i >= 0 {
		comm = comm[:i]
	}
	if len(comm) == 0 {
		return "", fmt.Errorf("PID %d のプロセス名が空です", pid)
	}
	return string(comm), nil
}
