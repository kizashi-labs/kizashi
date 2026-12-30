package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/agent/internal/installbinary"
)

// fakeLaunchctl は launchd の読み込み・実行の状態をディレクトリに持つ偽の launchctl。
// 本物と同じく、読み込まれていないジョブの print / bootout は失敗し、
// 読み込み済みのジョブの bootstrap は失敗する（Bootstrap failed: 5）。
const fakeLaunchctl = `#!/usr/bin/env bash
st="$FAKE_LAUNCHD_STATE"
echo "$*" >> "$st/calls.log"
label() { echo "${1#system/}"; }
case "$1" in
  print)
    l=$(label "$2")
    # bootout が戻った後も、ジョブの終了を待つあいだ読み込みが残ることがある。
    if [ -e "$st/countdown.$l" ]; then
      n=$(cat "$st/countdown.$l")
      if [ "$n" -le 0 ]; then rm -f "$st/countdown.$l" "$st/loaded.$l" "$st/running.$l"
      else echo $((n - 1)) > "$st/countdown.$l"; fi
    fi
    [ -e "$st/loaded.$l" ] || { echo "Could not find service \"$l\" in domain for system"; exit 113; }
    s="not running"; [ -e "$st/running.$l" ] && s="running"
    printf 'system/%s = {\n\tactive count = 1\n\tstate = %s\n\tendpoints = {\n\t}\n}\n' "$l" "$s";;
  bootout)
    l=$(label "$2")
    [ -e "$st/bootout-fails" ] && { echo "Boot-out failed: 1: Operation not permitted"; exit 1; }
    [ -e "$st/loaded.$l" ] || { echo "Boot-out failed: 3: No such process"; exit 3; }
    if [ -e "$st/bootout-async" ]; then echo 2 > "$st/countdown.$l"
    else rm -f "$st/loaded.$l" "$st/running.$l"; fi;;
  bootstrap)
    l=$(basename "$3" .plist)
    [ -e "$st/loaded.$l" ] && { echo "Bootstrap failed: 5: Input/output error"; exit 5; }
    [ -f "$3" ] || { echo "Bootstrap failed: 2: No such file or directory"; exit 2; }
    touch "$st/loaded.$l"
    [ -e "$st/start-fails" ] || touch "$st/running.$l";;
  kickstart)
    l=$(label "$3")
    [ -e "$st/loaded.$l" ] || { echo "Could not find service"; exit 113; }
    [ -e "$st/start-fails" ] || touch "$st/running.$l";;
  *) echo "unknown $*"; exit 64;;
esac
`

type launchdEnv struct {
	root, state, daemons, bin, data, target, source string
	l                                               launchd
}

const testLabel = "com.edrplatform.agent"

func newLaunchdEnv(t *testing.T) launchdEnv {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("bash の偽 launchctl を使う検査")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash がありません")
	}
	root := t.TempDir()
	e := launchdEnv{
		root:    root,
		state:   filepath.Join(root, "launchd-state"),
		daemons: filepath.Join(root, "Library", "LaunchDaemons"),
		bin:     filepath.Join(root, "opt", "edr-agent"),
		data:    filepath.Join(root, "etc", "edr-agent"),
	}
	e.target = filepath.Join(e.bin, "edr-agent")
	e.source = filepath.Join(root, "edr-agent-darwin-arm64")
	for _, d := range []string{e.state, e.daemons, e.bin, e.data} {
		mustDo(t, os.MkdirAll(d, 0o755))
	}
	t.Setenv("FAKE_LAUNCHD_STATE", e.state)
	lc := filepath.Join(root, "launchctl")
	mustDo(t, os.WriteFile(lc, []byte(fakeLaunchctl), 0o755))

	// .pkg と同じ形の plist（パスだけ一時ディレクトリへ）。
	b, err := os.ReadFile("../../../packaging/macos/com.edrplatform.agent.plist")
	if err != nil {
		t.Fatal(err)
	}
	plist := strings.NewReplacer(
		"/usr/local/bin/edr-watchdog", filepath.Join(e.bin, "edr-watchdog"),
		"/usr/local/bin/edr-agent", e.target,
		"/etc/edr/agent.toml", filepath.Join(e.data, "config.toml"),
	).Replace(string(b))
	mustDo(t, os.WriteFile(filepath.Join(e.daemons, testLabel+".plist"), []byte(plist), 0o644))

	mustDo(t, os.WriteFile(e.target, []byte("OLD-AGENT"), 0o755))
	mustDo(t, os.WriteFile(e.source, []byte("NEW-AGENT"), 0o755))
	mustDo(t, os.WriteFile(filepath.Join(e.data, "agent.sha256"), []byte(hexsum("OLD-AGENT")), 0o600))
	for n, c := range map[string]string{".update-pending": "{}", ".update-attempts": `{"attempts":3}`, "edr-agent.new": "STAGED"} {
		mustDo(t, os.WriteFile(filepath.Join(e.data, n), []byte(c), 0o644))
	}
	e.l = launchd{dir: e.daemons, launchctl: lc, stopTimeout: 2 * time.Second}
	return e
}

func (e launchdEnv) set(t *testing.T, names ...string) {
	for _, n := range names {
		mustDo(t, os.WriteFile(filepath.Join(e.state, n), nil, 0o644))
	}
}

func (e launchdEnv) calls() string {
	b, _ := os.ReadFile(filepath.Join(e.state, "calls.log"))
	return string(b)
}

func (e launchdEnv) run(t *testing.T) (*installbinary.Result, error) {
	t.Helper()
	sys := &installBinarySystem{service: e.l, show: e.l.show}
	p, err := resolveInstallPlan(installBinaryOpts{source: e.source, expect: hexsum("NEW-AGENT")}, sys, "darwin")
	if err != nil {
		t.Fatalf("入れ替え先を決められません: %v", err)
	}
	if p.Target != e.target || p.DataDir != e.data || strings.Join(p.Units, ",") != testLabel {
		t.Fatalf("plist から読んだ Plan が違います: %+v", p)
	}
	return installbinary.Run(p, installbinary.Options{
		Service: e.l,
		Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		GOOS:    "darwin",
	})
}

func mustDo(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func hexsum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func readStr(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// 動いているデーモン: bootout で外してから入れ替え、bootstrap で読み込み直す。
// （kill では KeepAlive が旧版をすぐ起こし直す）
func TestLaunchdSwapsARunningDaemon(t *testing.T) {
	e := newLaunchdEnv(t)
	e.set(t, "loaded."+testLabel, "running."+testLabel)
	res, err := e.run(t)
	if err != nil {
		t.Fatalf("失敗しました: %v\n%s", err, e.calls())
	}
	var verbs []string
	for _, l := range strings.Split(strings.TrimSpace(e.calls()), "\n") {
		if f := strings.Fields(l); len(f) > 0 && f[0] != "print" {
			verbs = append(verbs, f[0])
		}
	}
	if strings.Join(verbs, ",") != "bootout,bootstrap" {
		t.Errorf("launchctl の呼び方 = %v, want [bootout bootstrap]\n%s", verbs, e.calls())
	}
	if got := readStr(t, e.target); got != "NEW-AGENT" {
		t.Errorf("入れ替わっていません: %q", got)
	}
	if got := readStr(t, filepath.Join(e.data, "agent.sha256")); got != hexsum("NEW-AGENT") {
		t.Errorf("agent.sha256 = %q", got)
	}
	if got := readStr(t, filepath.Join(res.SetAsideDir, "edr-agent.new")); got != "STAGED" {
		t.Errorf("edr-agent.new を退避していません: %q", got)
	}
	if ok, _ := e.l.IsActive(testLabel); !ok {
		t.Error("起動し直されていません")
	}
}

// 読み込まれているが走っていない（スロットルされた）デーモン: 止めずに入れ替え、
// 最後に kickstart -k で起こし直す（bootstrap は「読み込み済み」で失敗する）。
func TestLaunchdKickstartsALoadedButStoppedDaemon(t *testing.T) {
	e := newLaunchdEnv(t)
	e.set(t, "loaded."+testLabel)
	if _, err := e.run(t); err != nil {
		t.Fatalf("失敗しました: %v\n%s", err, e.calls())
	}
	c := e.calls()
	if strings.Contains(c, "bootout") || !strings.Contains(c, "kickstart -k system/"+testLabel) {
		t.Errorf("launchctl の呼び方が違います:\n%s", c)
	}
}

// 起動しても走らないときは、入れ替えは済んだが動いていない（終了コード 4）と言う。
func TestLaunchdDaemonThatDoesNotRun(t *testing.T) {
	e := newLaunchdEnv(t)
	e.set(t, "loaded."+testLabel, "running."+testLabel, "start-fails")
	_, err := e.run(t)
	var ie *installbinary.Error
	if !errors.As(err, &ie) || ie.Outcome != installbinary.NotRunning {
		t.Fatalf("Outcome が NotRunning ではありません: %v", err)
	}
}

// 外せなければ何も変えない。
func TestLaunchdBootoutFailureChangesNothing(t *testing.T) {
	e := newLaunchdEnv(t)
	e.set(t, "loaded."+testLabel, "running."+testLabel, "bootout-fails")
	_, err := e.run(t)
	var ie *installbinary.Error
	if !errors.As(err, &ie) || ie.Outcome != installbinary.Unchanged {
		t.Fatalf("Outcome が Unchanged ではありません: %v", err)
	}
	// 操作者に見えるのは launchctl 自身の言い分であること（待ちの時間切れではなく）。
	if !strings.Contains(ie.Error(), "Operation not permitted") {
		t.Errorf("launchctl の失敗の理由が出ていません: %v", ie)
	}
	if got := readStr(t, e.target); got != "OLD-AGENT" {
		t.Errorf("入れ替えてしまいました: %q", got)
	}
	if _, err := os.Stat(filepath.Join(e.data, ".update-pending")); err != nil {
		t.Errorf("印を動かしてしまいました: %v", err)
	}
}

// plist が無いラベルは「入っていない」。他のラベルが入っていれば、そちらを選ぶ。
func TestLaunchdShowMissingPlist(t *testing.T) {
	e := newLaunchdEnv(t)
	u, err := e.l.show("com.kizashi.edr")
	if err != nil || u.Loaded {
		t.Errorf("plist の無いラベル = %+v, %v", u, err)
	}
}

// bootout はジョブの終了を待ち切らずに戻ることがある。外れるまで待ってから
// 入れ替え、最後は（読み込み済みへの kickstart ではなく）bootstrap で読み込み直す。
func TestLaunchdWaitsUntilTheDaemonIsBootedOut(t *testing.T) {
	e := newLaunchdEnv(t)
	e.set(t, "loaded."+testLabel, "running."+testLabel, "bootout-async")
	if _, err := e.run(t); err != nil {
		t.Fatalf("失敗しました: %v\n%s", err, e.calls())
	}
	c := e.calls()
	if strings.Contains(c, "kickstart") || !strings.Contains(c, "bootstrap system") {
		t.Errorf("外れる前に先へ進んでいます:\n%s", c)
	}
	if ok, _ := e.l.IsActive(testLabel); !ok {
		t.Error("起動し直されていません")
	}
}
