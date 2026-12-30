//go:build !windows

package keyfile

import (
	"fmt"
	"os"
)

// createPrivate creates a new, empty file in dir that only its owner can read
// or write. os.CreateTemp creates it 0600 (less under a stricter umask), so the
// key is never readable by others, not even before the rename.
func createPrivate(dir, prefix string) (*os.File, error) {
	return os.CreateTemp(dir, prefix+"*")
}

// auditOS reports an existing key that group or others can read, and leaves
// it as it is. Unlike on Windows, a broad mode here is not what happens by
// default (the agent and the installers write 0600), so someone set it on
// purpose, for example to let a non-root agent user read a root-owned key
// through its group. Tightening it could lock that agent out of its own key.
func auditOS(_ string, fi os.FileInfo) error {
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("秘密鍵を所有者以外も読めます（mode %v）。chmod 600 を推奨します", perm)
	}
	return nil
}
