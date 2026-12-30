//go:build !windows

package installbinary

import "os"

// renameFile は os.Rename。Linux では走っている実行ファイルの上にも rename
// できる（古い inode は閉じられるまで残る）ので、待つ理由が無い。
func renameFile(oldpath, newpath string) error { return os.Rename(oldpath, newpath) }
