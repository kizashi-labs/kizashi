// Package cpuprofile は、依頼ファイルが置かれたときだけ CPU プロファイルを取る。
//
// ★**稼働中の端末で「どの関数が CPU を使っているか」を測る手段が無かった。**
// 2026-10-19、WIN-ENDPOINT-02 のエージェントが 1 コアの 100% を使い続けて
// いたが、同じ実体の WIN-ENDPOINT-01 は 5%。設定の差（監視パス）を外しても
// 100% のまま（実験で確認）で、外から見えるのは「Go のスレッドが 4 本忙しい」
// までだった。
//
// 口はネットワークに開かない。データディレクトリに RequestFile を置くと、
// 次の確認（PollInterval ごと）でそれを消し、Duration だけ runtime/pprof で
// 測って同じディレクトリへ cpu-profile-<UTC>.pprof を書く。データディレクトリに
// 書けるのは管理者（root / Administrators）だけなので、依頼できるのも同じ。
// 分かるのは関数名と時間の割合で、イベントの中身や秘密は含まれない。
//
//	（Windows）New-Item C:\ProgramData\EDRAgent\cpu-profile.request
//	（Linux）  touch /etc/edr/cpu-profile.request
//
// 読むには同じ版のバイナリと `go tool pprof -top <bin> <file>`。
package cpuprofile

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime/pprof"
	"sort"
	"strings"
	"time"
)

const (
	// RequestFile はデータディレクトリに置く依頼ファイルの名前。
	RequestFile = "cpu-profile.request"
	// PollInterval は依頼ファイルを見に行く間隔。stat 1 回なので費用は無視できる。
	PollInterval = 30 * time.Second
	// Duration は 1 回の計測の長さ。
	Duration = 30 * time.Second
	// keep は残す結果の数。古いものから消す（依頼の連打でディスクを埋めない）。
	keep   = 3
	prefix = "cpu-profile-"
	suffix = ".pprof"
)

// startFn / stopFn は試験で差し替える（同じプロセスで pprof を 2 重に始めると失敗するため）。
var (
	startFn = pprof.StartCPUProfile
	stopFn  = pprof.StopCPUProfile
)

// Watch は ctx が終わるまで依頼ファイルを見張る。
func Watch(ctx context.Context, dir string) {
	t := time.NewTicker(PollInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if out, ok := Serve(ctx, dir, Duration); ok {
				slog.Info("[cpuprofile] CPU プロファイルを書きました", "file", out, "duration", Duration.String())
			}
		}
	}
}

// Serve は依頼があれば 1 回測る。依頼が無ければ何もしない (false)。
// 失敗は Warn で名指しする —— 依頼した人は結果のファイルが無いことしか
// 見えないので、理由をログに残す。
func Serve(ctx context.Context, dir string, d time.Duration) (string, bool) {
	req := filepath.Join(dir, RequestFile)
	if _, err := os.Stat(req); err != nil {
		if !os.IsNotExist(err) {
			slog.Warn("[cpuprofile] 依頼ファイルを確かめられません", "path", req, "error", err)
		}
		return "", false
	}
	// 先に消す。測っている間に置き直された依頼は次の回に回る。
	if err := os.Remove(req); err != nil {
		slog.Warn("[cpuprofile] 依頼ファイルを消せないので測りません（消せないと毎回測り続けるため）",
			"path", req, "error", err)
		return "", false
	}
	out := filepath.Join(dir, prefix+time.Now().UTC().Format("20060102T150405Z")+suffix)
	if err := record(ctx, out, d); err != nil {
		slog.Warn("[cpuprofile] CPU プロファイルを取れませんでした", "error", err)
		return "", false
	}
	prune(dir)
	return out, true
}

func record(ctx context.Context, out string, d time.Duration) error {
	f, err := os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("書き出し先を作れません: %w", err)
	}
	if err := startFn(f); err != nil {
		_ = f.Close()
		_ = os.Remove(out)
		return fmt.Errorf("計測を始められません: %w", err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
	stopFn()
	if err := f.Close(); err != nil {
		return fmt.Errorf("書き出しを閉じられません: %w", err)
	}
	return nil
}

// prune は結果を新しい順に keep 件だけ残す。名前に UTC の時刻が入るので
// 名前順＝時刻順。
func prune(dir string) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		slog.Warn("[cpuprofile] 古い結果を片付けられません", "dir", dir, "error", err)
		return
	}
	var names []string
	for _, e := range ents {
		n := e.Name()
		if strings.HasPrefix(n, prefix) && strings.HasSuffix(n, suffix) {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	for i := 0; i+keep < len(names); i++ {
		if err := os.Remove(filepath.Join(dir, names[i])); err != nil {
			slog.Warn("[cpuprofile] 古い結果を消せません", "file", names[i], "error", err)
		}
	}
}
