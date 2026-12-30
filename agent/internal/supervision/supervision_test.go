package supervision

import (
	"errors"
	"os"
	"os/exec"
	"strconv"
	"testing"

	"github.com/edr-platform/agent/internal/tamper"
)

func names(m map[int]string) func(int) (string, error) {
	return func(pid int) (string, error) {
		if n, ok := m[pid]; ok {
			return n, nil
		}
		return "", errors.New("no such process")
	}
}

func TestDetect(t *testing.T) {
	cases := []struct {
		name   string
		envPID string
		ppid   int
		procs  map[int]string
		want   State
	}{
		// 2026-09-29 の RHEL 機: systemd が agent を直接起動している。
		{"systemd が直接起動", "", 1, map[int]string{1: "/usr/lib/systemd/systemd"}, Unsupervised},
		{"Windows の SCM が直接起動", "", 640, map[int]string{640: "services.exe"}, Unsupervised},
		{"手で起動", "", 4242, map[int]string{4242: "/usr/bin/bash"}, Unsupervised},

		{"ウォッチドッグが PID を渡している", "777", 777, map[int]string{777: "/usr/local/bin/edr-watchdog"}, Supervised},
		// PID が一致していれば名前は見ない（改名・読めない場合でも通す）。
		{"PID 一致・名前が読めない", "777", 777, nil, Supervised},
		// #692 (2026-08-11) より前のウォッチドッグは PID を渡さない。
		{"古いウォッチドッグ (Linux)", "", 555, map[int]string{555: "/usr/local/bin/edr-watchdog"}, Supervised},
		{"古いウォッチドッグ (Windows)", "", 555, map[int]string{555: "edr-watchdog.exe"}, Supervised},
		{"古いウォッチドッグ (Windows のパス)", "", 555, map[int]string{555: `C:\Program Files\EDR\EDR-Watchdog.exe`}, Supervised},

		// ウォッチドッグが殺されて孤児になり、init に拾われた。
		{"ウォッチドッグが居なくなった", "777", 1, map[int]string{1: "/sbin/init"}, Unsupervised},
		{"ウォッチドッグが居なくなった・親が読めない", "777", 1, nil, Unsupervised},

		{"親を調べられない", "", 999, nil, Unknown},
		{"壊れた PID", "abc", 999, nil, Unknown},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := detect(c.envPID, c.ppid, names(c.procs))
			if got.State != c.want {
				t.Fatalf("State = %v, want %v (reason=%q)", got.State, c.want, got.Reason)
			}
			if got.Reason == "" {
				t.Error("理由が空です。ログとサーバ報告に出す材料がありません")
			}
		})
	}
}

// 実際の親プロセスで判定できること。**このテストのバイナリ自身を子として起こし**、
// 子の側で Detect() を呼ぶ。
//
//   - 親（このテスト）の PID を EDR_WATCHDOG_PID で渡す → 監督下
//   - 何も渡さない → 親の名前は supervision.test でウォッチドッグではない → 監督外
//
// 親の名前を取る OS ごとの実装が壊れていると、後者が Unknown になって落ちる。
func TestDetectRealParent(t *testing.T) {
	if os.Getenv("SUPERVISION_CHILD") == "1" {
		r := Detect()
		os.Stdout.WriteString(r.State.String())
		os.Exit(0)
	}

	run := func(env ...string) string {
		t.Helper()
		cmd := exec.Command(os.Args[0], "-test.run=^TestDetectRealParent$")
		cmd.Env = append(filteredEnv(), append(env, "SUPERVISION_CHILD=1")...)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("子プロセスが失敗しました: %v", err)
		}
		return string(out)
	}

	if got := run(tamper.WatchdogPIDEnv + "=" + strconv.Itoa(os.Getpid())); got != "supervised" {
		t.Errorf("親の PID を渡した子が %q と判定しました（want supervised）", got)
	}
	if got := run(); got != "unsupervised" {
		t.Errorf("ウォッチドッグでない親の子が %q と判定しました（want unsupervised）", got)
	}
	// 環境変数だけ受け継いで、親は別 —— 例えば孤児になったあと。
	if got := run(tamper.WatchdogPIDEnv + "=" + strconv.Itoa(os.Getpid()+100000)); got != "unsupervised" {
		t.Errorf("親と違う PID を渡された子が %q と判定しました（want unsupervised）", got)
	}
}

func filteredEnv() []string {
	var out []string
	for _, kv := range os.Environ() {
		if len(kv) >= len(tamper.WatchdogPIDEnv) && kv[:len(tamper.WatchdogPIDEnv)] == tamper.WatchdogPIDEnv {
			continue
		}
		out = append(out, kv)
	}
	return out
}
