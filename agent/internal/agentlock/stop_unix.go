//go:build !windows

package agentlock

import (
	"os"
	"syscall"
)

// terminateProcess は SIGTERM を送る。エージェントは SIGTERM で後片付けをして
// 終わる (cmd/agent/main.go) ので、まずこちらで促す。
func terminateProcess(pid int) error {
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return p.Signal(syscall.SIGTERM)
}

func killProcess(pid int) error {
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	if err := p.Signal(syscall.SIGKILL); err != nil {
		// 既に死んでいるなら目的は達している。
		if err == os.ErrProcessDone || err == syscall.ESRCH {
			return nil
		}
		return err
	}
	return nil
}
