//go:build windows

package supervision

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Windows の Toolhelp 経路で、実在するプロセスの実行ファイル名を引けること。
//
// **このファイルは、Windows の CI にこのパッケージを拾わせるためにもある。**
// .github/workflows/agent-os-tests.yml の Windows platform tests は、Windows 専用の
// テストファイル（`_windows_test.go` か `//go:build windows`）を持つパッケージだけを
// 流す。これが無い間、TestDetectRealParent（実際の親で判定する検査）は Windows で
// 一度も走っていなかった（2026-10-01 の run 36810142417 で確認）。
func TestParentNameFindsItselfOnWindows(t *testing.T) {
	name, err := parentName(os.Getpid())
	if err != nil {
		t.Fatalf("自分自身のプロセスを Toolhelp で引けません: %v", err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(name, filepath.Base(exe)) {
		t.Errorf("parentName(自分) = %q, want %q", name, filepath.Base(exe))
	}
}

// 存在しない PID は error にする（Unknown に落として、更新を止めない）。
func TestParentNameRejectsAMissingProcessOnWindows(t *testing.T) {
	// 4 の倍数でない PID は Windows では割り当てられない。
	if _, err := parentName(4*1_000_000 + 3); err == nil {
		t.Error("存在しない PID に名前を返しました")
	}
}
