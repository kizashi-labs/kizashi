// Package selfguard decides whether terminating a process would hit the EDR's
// own supervision chain (the agent itself, or its supervising watchdog).
//
// # なぜ要るのか
//
// エージェントがプロセスを終了させる経路は 2 本ある。サーバの kill_process
// （response.Executor.KillProcess）と、ブロックルールに一致したプロセスを
// 止めるプロセス監視（collector.ProcessMonitor）である。どちらも自分自身と
// 監督ウォッチドッグを外していなかった。edr-agent を殺せば対応処理が途中で
// 止まり、edr-watchdog を殺せば落ちた agent を起こし直す者が消える。
//
// 2026-09-24 に検証端末で観測したウォッチドッグの再起動嵐は wdrevive の
// 実機試験（#1248 の T4）だった。この判定はそれとは独立に塞ぐものである。
//
// # ★ 名前では判定しない
//
// 最初の版は実行ファイル名（edr-agent / edr-watchdog）で弾いていた。
// **マルウェアが edr-agent.exe と名乗るだけで kill を免れる。** Linux の
// /proc/<pid>/comm は prctl(PR_SET_NAME) で書き換えられ、サーバが添える
// ProcessName はテレメトリ由来で攻撃者が決められる。SOC が指定した悪性
// プロセスを止められない EDR は、自己除外が無いより悪い。
//
// 判定に使うのは、攻撃者が選べないものだけである:
//
//   - PID: 自分自身、および起動時に渡された監督ウォッチドッグの PID
//   - 実行ファイルの**フルパス**: インストール済みの実体（自分の
//     os.Executable と、ウォッチドッグが渡す EDR_WATCHDOG_PATH）と一致するか。
//     インストール先に書ける攻撃者は、既に EDR の実体を差し替えられる。
package selfguard

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/edr-platform/agent/internal/tamper"
	"github.com/edr-platform/agent/internal/wdupdate"
)

// Target reports whether terminating pid would hit the EDR's own supervision
// chain, and why. Callers must not terminate a protected pid.
func Target(pid int) (string, bool) {
	if pid <= 0 {
		return fmt.Sprintf("無効な PID %d", pid), true
	}
	if pid == os.Getpid() {
		return "エージェント自身", true
	}

	path, perr := processPath(pid)

	// 監督ウォッチドッグは PID で守る。ただし **PID は再利用される**。
	// EDR_WATCHDOG_PID は起動時の値のままで、wdrevive がウォッチドッグを
	// 起こし直した後も古い PID を指している。その PID が無関係なプロセスに
	// 再利用されたとき、そのプロセスを kill できなくしてはいけない。
	// ウォッチドッグが自分の場所（EDR_WATCHDOG_PATH）を渡していて、その PID の
	// 実行ファイルのパスがそれと違えば、別のプロセスである。パスを引けない、
	// あるいは場所を渡さない古いウォッチドッグのときは、確かめられないので
	// 守る側に倒す（同じディレクトリに居るという推測で保護を外さない）。
	//
	// 保護を外すのは「別の実体だ」と**確かめられたときだけ**である。
	if wd := tamper.WatchdogPIDFromEnv(); wd > 0 && pid == wd {
		declared := strings.TrimSpace(os.Getenv(wdupdate.PathEnv))
		reused := perr == nil && declared != "" && !matches(path, watchdogPaths())
		if !reused {
			return "監督ウォッチドッグ", true
		}
	}

	if perr == nil && matches(path, protectedPaths()) {
		return fmt.Sprintf("EDR の実行ファイル %s", path), true
	}
	return "", false
}

var (
	selfOnce sync.Once
	selfPath string
)

// selfExecutable is the agent's own executable, resolved once.
func selfExecutable() string {
	selfOnce.Do(func() {
		if p, err := os.Executable(); err == nil {
			if r, err := filepath.EvalSymlinks(p); err == nil {
				p = r
			}
			selfPath = p
		}
	})
	return selfPath
}

// watchdogPaths are where the supervising watchdog's executable lives: the
// path the watchdog hands down (EDR_WATCHDOG_PATH), and the installed layout's
// sibling of the agent. Both are paths only an administrator can write to.
func watchdogPaths() []string {
	var out []string
	if p := strings.TrimSpace(os.Getenv(wdupdate.PathEnv)); p != "" {
		// **解決してから比べる。** 比べる相手（/proc/<pid>/exe、Windows の
		// QueryFullProcessImageName）は実体側のパスを返す。インストール先が
		// symlink の下にある、あるいは 8.3 短縮名で渡された場合、解決しないと
		// 本物のウォッチドッグを「PID を再利用した別のプロセス」と読み、
		// 保護を外す。解決できなければ渡されたまま使う。
		if r, err := filepath.EvalSymlinks(p); err == nil {
			p = r
		}
		out = append(out, p)
	}
	if self := selfExecutable(); self != "" {
		name := "edr-watchdog"
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		out = append(out, filepath.Join(filepath.Dir(self), name))
	}
	return out
}

func protectedPaths() []string {
	return append([]string{selfExecutable()}, watchdogPaths()...)
}

func matches(path string, candidates []string) bool {
	if path == "" {
		return false
	}
	for _, c := range candidates {
		if c != "" && samePath(path, c) {
			return true
		}
	}
	return false
}

// samePath compares two executable paths. Windows paths are case-insensitive.
// Linux reports a replaced binary as "<path> (deleted)"; the running image is
// still the one installed there, so the suffix is ignored.
func samePath(a, b string) bool {
	a = filepath.Clean(strings.TrimSuffix(a, " (deleted)"))
	b = filepath.Clean(strings.TrimSuffix(b, " (deleted)"))
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}
