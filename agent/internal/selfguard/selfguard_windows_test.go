//go:build windows

package selfguard

// このファイルがあること自体に意味がある。
//
// Windows platform tests（agent-os-tests.yml）は、**Windows 専用のテスト
// ファイルを持つパッケージだけ**を探して回す。selfguard の検査は OS 非依存の
// selfguard_test.go だけだったので、2026-10-01 に CI が戻った最初の実行で
// このパッケージは 1 本も走っていなかった（#1255 で「Windows でも走る」と
// 書いたのは誤りだった）。このファイルで探索に拾わせ、selfguard_test.go の
// 実プロセスの検査（名前だけでは守らない・インストール済みの実体なら守る・
// PID の再利用）も Windows で走らせる。

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/edr-platform/agent/internal/tamper"
	"github.com/edr-platform/agent/internal/wdupdate"
)

// QueryFullProcessImageName で自分の実体を引けること。引けないと、パスでの
// 判定が Windows で一度も成り立たない（PID の判定だけが残る）。
func TestProcessPathMatchesExecutableOnWindows(t *testing.T) {
	got, err := processPath(os.Getpid())
	if err != nil {
		t.Fatalf("自プロセスの実行ファイルを引けません: %v", err)
	}
	if !samePath(got, selfExecutable()) {
		t.Errorf("processPath = %q, os.Executable = %q。同じ実体を別物と読んでいます", got, selfExecutable())
	}
}

// ウォッチドッグの場所が 8.3 短縮名で渡されても、本物を守ること。
// 2026-10-01 の Windows CI で FIM が RUNNER~1 と runneradmin の食い違いで
// 落ちたのと同じ形を、ここでは実プロセスで確かめる。
func TestShortNameWatchdogPathIsProtectedOnWindows(t *testing.T) {
	cmd, path := startNamed(t, t.TempDir(), "edr-watchdog")

	long, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetShortPathName(long, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 {
		t.Skipf("8.3 短縮名を取れません: %v", err)
	}
	short := windows.UTF16ToString(buf[:n])
	if samePath(short, path) {
		t.Skipf("このボリュームでは 8.3 短縮名が作られていません（%s）", short)
	}

	t.Setenv(wdupdate.PathEnv, short)
	t.Setenv(tamper.WatchdogPIDEnv, strconv.Itoa(cmd.Process.Pid))
	if reason, ok := Target(cmd.Process.Pid); !ok {
		t.Errorf("8.3 短縮名 %q で渡されたウォッチドッグ（実体 %q）を保護していません（%q）",
			short, filepath.Clean(path), reason)
	}
}
