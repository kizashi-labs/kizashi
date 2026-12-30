//go:build windows

package windows

import (
	"os"

	"golang.org/x/sys/windows"
)

// openSharedRead opens path for reading **without blocking other processes from
// renaming or deleting it**.
//
// Go の `os.Open` は Windows では `FILE_SHARE_READ|FILE_SHARE_WRITE` で開きます。
// **`FILE_SHARE_DELETE` が無いので、開いている間そのファイルは rename も
// delete もできません**（相手には ERROR_SHARING_VIOLATION が返ります）。
//
// エージェントは監視対象の変更を検知するたびに、そのファイルを開いて
// MD5/SHA1/SHA256 を計算します。既定の監視先には `C:\ProgramData` と
// `C:\Windows\System32` と `C:\Users` が subtree で入っており、**そこで動く
// 他のソフトの正常な操作を、ハッシュ計算のあいだ妨げます。**
//
// 2026-09-01、検証端末で実際に踏みました。SSM が自分の作業ファイルを
// 差し替えられず、繰り返し失敗していました:
//
//	rename C:\ProgramData\Amazon\SSM\...\tmp\master-... → master-...:
//	The process cannot access the file because it is being used by another process.
//
// **EDR が他のソフトを壊すのは、検知が漏れるより悪い**ので、読むときは必ず
// 3 つの共有を許します。ハッシュの正しさには影響しません（読んでいる最中に
// 消された場合は読み取りエラーになり、呼び出し側が「ハッシュ無し」として
// 扱います —— 掴んで止めるより、その方が正しい）。
func openSharedRead(path string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(
		p,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_SEQUENTIAL_SCAN,
		0,
	)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}
