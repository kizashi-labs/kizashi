package selfguard

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/edr-platform/agent/internal/tamper"
	"github.com/edr-platform/agent/internal/wdupdate"
)

func TestSelfAndInvalidPIDAreProtected(t *testing.T) {
	for _, pid := range []int{os.Getpid(), 0, -1} {
		if _, ok := Target(pid); !ok {
			t.Errorf("pid %d を保護していません", pid)
		}
	}
}

// startNamed copies the test binary to dir/name and runs it as a sleeping
// child, so the tests act on a real process whose executable path is known.
func startNamed(t *testing.T, dir, name string) (*exec.Cmd, string) {
	t.Helper()
	if runtime.GOOS == "darwin" {
		t.Skip("macOS には /proc が無く、パスでの判定を行わない")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	dst := filepath.Join(dir, name)
	if err := copyExecutable(self, dst); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(dst, "-test.run=^TestHelperProcessSleep$")
	cmd.Env = append(os.Environ(), "EDR_SELFGUARD_HELPER=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	if r, err := filepath.EvalSymlinks(dst); err == nil {
		dst = r
	}
	return cmd, dst
}

// ★ **名前を名乗るだけでは守られない。** レビュー (#1255) で実測された
// 抜け道そのもの: edr-agent と名乗った無関係なプロセスが kill を免れた。
func TestNameAloneIsNotProtected(t *testing.T) {
	t.Setenv(wdupdate.PathEnv, "")
	t.Setenv(tamper.WatchdogPIDEnv, "")
	for _, name := range []string{"edr-agent", "edr-watchdog"} {
		cmd, path := startNamed(t, t.TempDir(), name)
		if reason, ok := Target(cmd.Process.Pid); ok {
			t.Errorf("%s を名乗っただけのプロセス (%s) を保護しています: %s。"+
				"マルウェアが名前を変えるだけで kill を免れます", name, path, reason)
		}
	}
}

// インストール済みの実体（ウォッチドッグが渡したパス）なら守る。
func TestInstalledWatchdogPathIsProtected(t *testing.T) {
	cmd, path := startNamed(t, t.TempDir(), "edr-watchdog")
	t.Setenv(wdupdate.PathEnv, path)
	t.Setenv(tamper.WatchdogPIDEnv, "")
	if _, ok := Target(cmd.Process.Pid); !ok {
		t.Errorf("インストール済みのウォッチドッグ (%s) を保護していません", path)
	}
}

// 監督ウォッチドッグの PID でも、その PID が別の実体に再利用されていたら
// 守らない。守ると、無関係なプロセスが kill できなくなる。
func TestReusedWatchdogPIDIsNotProtected(t *testing.T) {
	cmd, _ := startNamed(t, t.TempDir(), "unrelated")
	t.Setenv(tamper.WatchdogPIDEnv, strconv.Itoa(cmd.Process.Pid))
	t.Setenv(wdupdate.PathEnv, filepath.Join(t.TempDir(), "edr-watchdog"))
	if reason, ok := Target(cmd.Process.Pid); ok {
		t.Errorf("ウォッチドッグの PID を再利用した別プロセスを保護しています: %s", reason)
	}
}

// ウォッチドッグの PID で、実体も一致すれば守る。
func TestWatchdogPIDWithMatchingPathIsProtected(t *testing.T) {
	cmd, path := startNamed(t, t.TempDir(), "edr-watchdog")
	t.Setenv(tamper.WatchdogPIDEnv, strconv.Itoa(cmd.Process.Pid))
	t.Setenv(wdupdate.PathEnv, path)
	if _, ok := Target(cmd.Process.Pid); !ok {
		t.Error("監督ウォッチドッグを保護していません")
	}
}

// 場所を渡さない古いウォッチドッグでは、PID だけで守る（推測で外さない）。
func TestWatchdogPIDWithoutDeclaredPathIsProtected(t *testing.T) {
	cmd, _ := startNamed(t, t.TempDir(), "somewhere-else")
	t.Setenv(tamper.WatchdogPIDEnv, strconv.Itoa(cmd.Process.Pid))
	t.Setenv(wdupdate.PathEnv, "")
	if _, ok := Target(cmd.Process.Pid); !ok {
		t.Error("場所を渡さないウォッチドッグを PID で保護していません")
	}
}

func TestSamePath(t *testing.T) {
	if !samePath("/opt/edr/edr-agent (deleted)", "/opt/edr/edr-agent") {
		t.Error("更新で置き換わった実体 (deleted) を別物と扱っています")
	}
	if samePath("/tmp/edr-agent", "/opt/edr/edr-agent") {
		t.Error("別の場所の同名ファイルを同じ実体と扱っています")
	}
	if runtime.GOOS == "windows" && !samePath(`C:\Program Files\EDR Agent\edr-agent.exe`, `c:\program files\edr agent\EDR-AGENT.EXE`) {
		t.Error("Windows のパスを大文字小文字で区別しています")
	}
}

// TestHelperProcessSleep is not a test: it is the child process started above.
func TestHelperProcessSleep(t *testing.T) {
	if os.Getenv("EDR_SELFGUARD_HELPER") != "1" {
		t.Skip("子プロセス用")
	}
	time.Sleep(60 * time.Second)
}

func copyExecutable(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// ウォッチドッグの場所が symlink 経由で渡されても、本物を守ること。
//
// 比べる相手（/proc/<pid>/exe、Windows の QueryFullProcessImageName）は
// **実体側のパス**を返す。渡された場所を解決しないまま比べると、インストール
// 先が symlink の下にある端末（Windows なら 8.3 短縮名で渡された場合）で、
// 本物のウォッチドッグを「PID を再利用した別のプロセス」と読み、保護を外す。
// 2026-10-01 の Windows CI で FIM が同じ食い違い（RUNNER~1 と runneradmin）で
// 落ちたのを受けて確かめた。
func TestWatchdogPathThroughSymlinkIsProtected(t *testing.T) {
	realDir := t.TempDir()
	cmd, _ := startNamed(t, realDir, "edr-watchdog")

	linkDir := filepath.Join(t.TempDir(), "install")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Skipf("symlink を作れません: %v", err)
	}
	name := "edr-watchdog"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	t.Setenv(wdupdate.PathEnv, filepath.Join(linkDir, name))
	t.Setenv(tamper.WatchdogPIDEnv, strconv.Itoa(cmd.Process.Pid))

	if reason, ok := Target(cmd.Process.Pid); !ok {
		t.Errorf("symlink 経由で渡された場所のウォッチドッグを保護していません（%q）。"+
			"本物を PID 再利用と取り違えています", reason)
	}
}
