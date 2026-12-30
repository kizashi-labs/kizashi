//go:build windows

package installbinary

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// 置き換え先が使用中（共有削除なしで開かれている）あいだは待ち、放されたら入れ替える。
// サービスが Stopped になっても、プロセスの後始末が終わるまで実体は掴まれている。
func TestRenameWaitsWhileTargetIsInUse(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "new")
	dst := filepath.Join(dir, "edr-agent.exe")
	must(t, os.WriteFile(src, []byte("NEW"), 0o644))
	must(t, os.WriteFile(dst, []byte("OLD"), 0o644))
	p, _ := windows.UTF16PtrFromString(dst)
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	saved := renameWait
	t.Cleanup(func() { renameWait = saved })

	// 放さないままでは、待ちの上限で失敗を返す（呼び出し側が元に戻す）。
	renameWait = 300 * time.Millisecond
	err = renameFile(src, dst)
	if err == nil || !inUse(err) {
		t.Fatalf("使用中なのに入れ替えたか、別の理由で失敗しました: %v", err)
	}
	// 何が掴んでいそうか、どう確かめるかを名指しすること。
	if !strings.Contains(err.Error(), "tasklist") || !strings.Contains(err.Error(), "edr-agent.exe") {
		t.Errorf("確かめ方が示されていません: %v", err)
	}

	go func() {
		time.Sleep(700 * time.Millisecond)
		windows.CloseHandle(h)
	}()
	renameWait = 10 * time.Second
	if err := renameFile(src, dst); err != nil {
		t.Fatalf("放された後も入れ替えられません: %v", err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "NEW" {
		t.Errorf("中身 = %q", b)
	}
}
