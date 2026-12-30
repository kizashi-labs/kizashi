//go:build !windows

package agentlock

import (
	"errors"
	"os"
	"syscall"
)

func openLockFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o644)
}

// openExistingLockFile は既にあるものだけを開く。無ければ os.IsNotExist。
func openExistingLockFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR, 0o644)
}

// tryLock は flock(LOCK_EX|LOCK_NB)。
//
// flock は open file description に紐づくので、**プロセスが死ねば fd が閉じ、
// カーネルが必ず解放する。** 孤児が残した flock が居座ることはない。
// advisory ロックなので、ロックを知らないプロセスの読み書きは妨げない ——
// ここでは「誰かが握っているか」を問うためだけに使うので、それでよい。
func tryLock(f *os.File) (bool, error) {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err == nil {
		return true, nil
	}
	// EWOULDBLOCK と EAGAIN は Linux では同じ値なので switch では書けない。
	if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EACCES) {
		return false, nil
	}
	return false, err
}

func unlock(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}
