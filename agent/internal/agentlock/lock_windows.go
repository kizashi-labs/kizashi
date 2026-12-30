//go:build windows

package agentlock

import (
	"os"

	"golang.org/x/sys/windows"
)

// Windows のバイト範囲ロックは **mandatory** で、ロックした範囲は他ハンドルから
// 読めなくなる。記録の JSON は先頭に書くので、**ファイルの中身から遥か後ろ**の
// 1 バイトを掴む。こうすると「握られているか」は問えるのに、こちらを止めようと
// している相手（ウォッチドッグ）は記録を普通に読める。
const (
	lockOffsetLow  = 0
	lockOffsetHigh = 1 << 30 // 実効オフセット 2^62 バイト目
)

func openLockFile(path string) (*os.File, error) {
	// Go の os.OpenFile は FILE_SHARE_READ|FILE_SHARE_WRITE で開くので、
	// 走っているエージェントがロックを握ったままでもウォッチドッグが開ける。
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o644)
}

// openExistingLockFile は既にあるものだけを開く。無ければ os.IsNotExist。
func openExistingLockFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDWR, 0o644)
}

func tryLock(f *os.File) (bool, error) {
	ol := new(windows.Overlapped)
	ol.Offset = lockOffsetLow
	ol.OffsetHigh = lockOffsetHigh
	err := windows.LockFileEx(
		windows.Handle(f.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, 1, 0, ol,
	)
	if err == nil {
		return true, nil
	}
	if err == windows.ERROR_LOCK_VIOLATION || err == windows.ERROR_IO_PENDING {
		return false, nil
	}
	return false, err
}

func unlock(f *os.File) error {
	ol := new(windows.Overlapped)
	ol.Offset = lockOffsetLow
	ol.OffsetHigh = lockOffsetHigh
	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, ol)
}
