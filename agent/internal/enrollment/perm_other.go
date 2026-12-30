//go:build !windows

package enrollment

import (
	"fmt"
	"os"
	"syscall"
)

// copyPermissions gives dst src's mode and, when it differs from dst's, owner
// and group. The agent runs as root, which may chown; an unprivileged run
// (tests) creates dst with its own uid, which already matches.
func copyPermissions(src, dst string) error {
	fi, err := os.Stat(src)
	if err != nil {
		return err
	}
	if err := os.Chmod(dst, fi.Mode().Perm()); err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	dfi, err := os.Stat(dst)
	if err != nil {
		return err
	}
	if ds, ok := dfi.Sys().(*syscall.Stat_t); ok && ds.Uid == st.Uid && ds.Gid == st.Gid {
		return nil
	}
	if err := os.Chown(dst, int(st.Uid), int(st.Gid)); err != nil {
		return fmt.Errorf("keep owner %d:%d: %w", st.Uid, st.Gid, err)
	}
	return nil
}
