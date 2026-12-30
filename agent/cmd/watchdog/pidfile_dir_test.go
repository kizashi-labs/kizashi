package main

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// エージェントの PID は --pidfile と同じディレクトリに置く（台帳 P1-13）。
// 以前は旗を無視して既定の /var/run に書こうとし、deb / rpm の unit（User=edr）
// では黙って失敗していた。
func TestChildPIDFollowsThePIDFileDirectory(t *testing.T) {
	old := childPIDDir
	defer func() { childPIDDir = old }()

	dir := t.TempDir()
	childPIDDir = filepath.Dir(filepath.Join(dir, "edr-watchdog.pid"))
	writeChildPID(4242)

	b, err := os.ReadFile(filepath.Join(dir, "edr-agent.pid"))
	if err != nil {
		t.Fatalf("edr-agent.pid が --pidfile のディレクトリに無い: %v", err)
	}
	if string(b) != strconv.Itoa(4242) {
		t.Errorf("中身: %q", b)
	}
}
