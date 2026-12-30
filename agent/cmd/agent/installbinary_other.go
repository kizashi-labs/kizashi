//go:build !linux && !windows && !darwin

package main

import "errors"

// newInstallBinarySystem は Linux・Windows・macOS 以外では使えない
// （エージェント自体がそれ以外を出荷していない）。
func newInstallBinarySystem() (*installBinarySystem, error) {
	return nil, errors.New("install-binary は Linux（systemd）・Windows・macOS（launchd）だけに対応しています")
}
