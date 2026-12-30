//go:build windows

package windows

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// 作業ディレクトリ（Sigma CurrentDirectory、台帳 P4-38）を PEB から読めること。
// 本物の子プロセスを作業ディレクトリ付きで起動し、agent と同じ権限の handle で読む。
//
// 位置（RTL_USER_PROCESS_PARAMETERS の 0x38）を取り違えると、別の UNICODE_STRING
// （DllPath・ImagePathName など）や空が返る。どちらもこの試験で落ちる。
func TestReadCurrentDirectoryFromLiveChild(t *testing.T) {
	dir := t.TempDir()
	// ping は 30 秒ほど生きる。読み終えたら殺す。
	cmd := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "PING.EXE"), "-n", "30", "127.0.0.1")
	cmd.Dir = dir
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })

	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, uint32(cmd.Process.Pid))
	if err != nil {
		t.Fatalf("OpenProcess: %v", err)
	}
	defer windows.CloseHandle(h)

	// 起動直後は PEB がまだ埋まっていないことがあるので、少しだけ待つ。
	var got string
	for i := 0; i < 50 && got == ""; i++ {
		got = readCurrentDirectory(h)
		if got == "" {
			time.Sleep(20 * time.Millisecond)
		}
	}

	// Windows は作業ディレクトリを末尾 `\` 付きで持つ。TempDir は短い名前
	// （RUNNER~1 など）で返ることがあるので、長い名前に揃えて比べる。
	want := cwdLongName(t, dir)
	if !strings.HasSuffix(want, `\`) {
		want += `\`
	}
	if !strings.EqualFold(cwdLongName(t, got), want) {
		t.Fatalf("readCurrentDirectory = %q, want %q", got, want)
	}

	// 同じ構造体から読むコマンドラインが変わっていないこと（共通化の巻き添え）。
	if cl := readCommandLine(h); !strings.Contains(strings.ToLower(cl), "ping") || !strings.Contains(cl, "127.0.0.1") {
		t.Fatalf("readCommandLine = %q, want the ping command line", cl)
	}
}

// 終わったプロセスでは空（Sigma の null として扱われ、ルールは除外側に倒れる）。
func TestReadCurrentDirectoryEmptyForExitedProcess(t *testing.T) {
	cmd := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe"), "/c", "exit", "0")
	cmd.Dir = t.TempDir()
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, uint32(cmd.Process.Pid))
	if err != nil {
		_ = cmd.Wait()
		t.Skipf("process exited before it could be opened: %v", err)
	}
	defer windows.CloseHandle(h)
	_ = cmd.Wait()
	if got := readCurrentDirectory(h); got != "" {
		t.Fatalf("readCurrentDirectory on an exited process = %q, want empty", got)
	}
}

func cwdLongName(t *testing.T, p string) string {
	t.Helper()
	u, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return p
	}
	buf := make([]uint16, windows.MAX_PATH)
	n, err := windows.GetLongPathName(u, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 || int(n) > len(buf) {
		return p
	}
	return windows.UTF16ToString(buf[:n])
}
