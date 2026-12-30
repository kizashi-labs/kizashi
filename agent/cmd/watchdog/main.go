// EDR Agent Watchdog
//
// Runs the EDR agent as a supervised subprocess and automatically restarts it
// if it exits unexpectedly. This is the entry point for OS service managers
// (systemd, Windows Service, launchd) — the watchdog is what gets registered,
// and it in turn manages the agent lifecycle.
//
// Usage: edr-watchdog --agent /usr/local/bin/edr-agent --config /etc/edr/agent.toml
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/edr-platform/agent/internal/agentlock"
	"github.com/edr-platform/agent/internal/cliargs"
	"github.com/edr-platform/agent/internal/config"
	"github.com/edr-platform/agent/internal/integrity"
	"github.com/edr-platform/agent/internal/tamper"
	"github.com/edr-platform/agent/internal/wdupdate"
)

// version は配布時に `-ldflags "-X main.version=…"` で焼き込む。
//
// **これが無い間、`agent/Makefile` の `-X main.version` は何もしていなかった。**
// リンカは存在しないシンボルへの `-X` を黙って捨てるので、出荷している
// ウォッチドッグは版を一切名乗れず、「この端末のウォッチドッグは古いか」を
// 誰も答えられなかった（エージェント側には `var version` がある）。
//
// なお**自動更新の要否判定はこの値を見ない**。版を持たない実体が現に出回って
// いる以上、判定はダイジェストで行う（internal/updater/watchdog.go）。
// ここは人間とログのためにある。
var version = "dev"

const (
	minRestartDelay = 2 * time.Second
	maxRestartDelay = 5 * time.Minute
	// Reset backoff after the process runs for this long without crashing
	stableThreshold = 30 * time.Second
	// If an updated binary crashes within this window, roll back to the backup
	updateStableThreshold = 60 * time.Second
)

func main() {
	agentBin := flag.String("agent", defaultAgentBin(), "path to edr-agent binary")
	configFile := flag.String("config", defaultConfigFile(), "path to agent config file")
	pidFile := flag.String("pidfile", defaultPIDFile(), "watchdog PID file")
	maxCrashes := flag.Int("max-crashes", 0, "max consecutive crashes before giving up (0 = unlimited)")
	showVersion := flag.Bool("version", false, "print version and exit")
	selftest := flag.Bool("selftest", false, "起動できることを自己申告して終了する（更新前の検査に使う）")
	logPath := flag.Bool("log-path", false, "ログの書き先を優先順に表示して終了する（サービスと同じ --config を渡すこと）")
	flag.Parse()

	// 知らない引数を黙って捨てて起動しない（internal/cliargs）。
	if err := cliargs.Reject("edr-watchdog", flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	// **--selftest は据える前の検査で、新しい実体を子プロセスとして走らせる。**
	// ここより前で PID ファイルを書いたりログを開いたりすると、検査のたびに
	// 走っている本物のウォッチドッグの状態を壊す。設定ファイルも読まない。
	if *selftest {
		fmt.Println(selftestOutput())
		return
	}
	if *showVersion {
		fmt.Printf("edr-watchdog %s\n", version)
		return
	}

	// **「どのファイルを読めばいいのか」に、ログを読まずに答える。**
	//
	// 2026-09-16、検証端末で 0 バイトの watchdog.log を追えませんでした。書き先を
	// 名乗る唯一の行が、その書き先のファイルの中にあったからです。端末には配置の
	// 異なるインストーラの痕跡が複数残り、入れ直してもログは消えないので、
	// **直った後も古い 0 バイトのファイルがそこに在り続けます。**
	if *logPath {
		printLogPaths(*configFile, os.Stdout)
		return
	}

	// **ログをファイルにも出します。** install.ps1 が案内する
	// <InstallDir>\logs\watchdog.log は、これが無い間ずっと存在しませんでした
	// —— バイナリの入れ替えを行う唯一のプロセスが、何も残していませんでした。
	logCloser, logDir := setupFileLogger(*configFile)
	if logCloser != nil {
		defer logCloser.Close()
	}
	// 子プロセスの stdout/stderr も残します。**パニックのスタックはここにしか
	// 出ません**（slog には出ず、サービス実行では stderr が捨てられます）。
	// 置き場は watchdog.log が実際に書けたディレクトリに揃えます。
	if c := setupAgentOutput(logDir); c != nil {
		defer c.Close()
	}

	// Write PID file
	// エージェントの PID も同じディレクトリに置く（以前は旗を無視して既定の
	// /var/run に書こうとし、deb / rpm の unit では黙って失敗していた）。
	childPIDDir = filepath.Dir(*pidFile)
	if err := writePID(*pidFile); err != nil {
		slog.Warn("PIDファイルの書き込みに失敗しました", "path", *pidFile, "error", err)
	}
	defer os.Remove(*pidFile)

	slog.Info("EDRエージェント ウォッチドッグを起動しました",
		"agent", *agentBin,
		"config", *configFile,
		"pid", os.Getpid(),
	)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Handle termination signals: propagate to child then exit cleanly
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		sig := <-sigCh
		slog.Info("シャットダウンシグナルを受信しました", "signal", sig)
		cancel()
	}()

	// Windows: register with the SCM before supervising anything.
	//
	// **install.ps1 は watchdog をサービスとして登録します。** 名乗らないと
	// SCM は起動失敗と見なしてプロセスを落とすので、監督ループより前に
	// 済ませます。対話実行では no-op です。
	// 判定に失敗しても起動は続ける（対話起動かもしれない）が、**黙っては続けない**。
	// ここが記録されないと、サービスとして起動されたのに SCM へ名乗れて
	// いない状態が、そのまま「起動しない」としてだけ現れる。
	if err := startWindowsServiceIfNeeded(cancel); err != nil {
		slog.Warn("[watchdog] Windows サービス登録の判定に失敗しました", "error", err)
	}

	runSupervisor(ctx, *agentBin, *configFile, *maxCrashes)
	slog.Info("ウォッチドッグを終了します")
}

// updateMarker is the JSON structure written by the updater into {dataDir}/.update-pending.
type updateMarker struct {
	NewBinary string `json:"new_binary"`
	Version   string `json:"version"`
	Timestamp string `json:"timestamp"`
	// SHA256 は据えるべき中身のダイジェスト。1.4.66 までのエージェントは書かない。
	SHA256 string `json:"sha256"`
}

// errStagedDigest は、置かれていた更新の中身が印のダイジェストと違うこと。
var errStagedDigest = errors.New("置かれた更新の中身が、取得時に検証したものと違います")

// backupBinPath returns the path that should be used for the pre-update backup of agentBin.
func backupBinPath(agentBin string) string {
	if runtime.GOOS == "windows" {
		return agentBin[:len(agentBin)-len(filepath.Ext(agentBin))] + ".bak.exe"
	}
	return agentBin + ".bak"
}

// renameFn は os.Rename。**検査で EXDEV を起こすために差し替えます。**
// 実機で起きた不具合そのものを再現する以外に、この経路を通す方法がありません。
var renameFn = os.Rename

// moveIntoPlace は src を dst へ据えます。**同じディレクトリ内での rename だけを
// 使います。**
//
// ## なぜ rename 一発ではいけないのか
//
// 2026-09-08、検証端末で自動更新が**一度も成立していない**ことが分かりました。
// エージェントは更新を適用して終了し、ウォッチドッグが入れ替えようとして毎回
// これで落ちていました:
//
//	新しいバイナリの移動に失敗しました:
//	  rename /etc/edr/edr-agent.new /usr/local/bin/edr-agent: invalid cross-device link
//
// **両者は同じファイルシステム上にあります** (`stat -c %d` は同じ 66305、
// シェルからの rename は成功する)。EXDEV になるのは systemd の
// `ReadWritePaths=/var/log/edr /var/lib/edr /var/run /etc/edr` が
// **サービスのマウント名前空間で /etc/edr を別マウントにする**ためです。
// 出荷している unit ファイル自身が、出荷している更新経路を壊していました。
//
// しかも症状が**更新の永久ループ**でした。適用 → 終了 → 入れ替え失敗 →
// 旧版で再起動 → 30 秒後にまた適用、を 33 秒周期で延々繰り返します。
// サーバから見ると「更新を提示し続けている」だけで、端末が回り続けている
// ことは分かりません。
//
// staging 先 (dataDir) と実体の置き場 (agentBin) が同じファイルシステムに
// ある保証はどこにもありません。**dst のディレクトリへ一度コピーしてから、
// その中で rename します。** 置き換えの原子性は保たれ、マウント構成に
// 依存しません。
func moveIntoPlace(src, dst, wantSHA string) error {
	tmp, err := copyBeside(src, dst, wantSHA)
	if err != nil {
		return err
	}
	return installCopy(tmp, src, dst)
}

// copyBeside は src を dst の隣へ写し、**写した中身**が wantSHA と一致することを
// 確かめる。src を別に読んで照合すると、照合した後に変わったものを据えうる。
// dst には触れない。
func copyBeside(src, dst, wantSHA string) (string, error) {
	tmp := dst + ".new-tmp"
	// 前回の残骸があれば消してから。
	_ = os.Remove(tmp)

	got, err := copyExecutable(src, tmp)
	if err == nil && wantSHA != "" && !strings.EqualFold(got, wantSHA) {
		err = fmt.Errorf("%w: got sha256:%s want sha256:%s", errStagedDigest, got, wantSHA)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return tmp, nil
}

// installCopy は copyBeside の写しを dst へ据え、staging 側の src を消す。
func installCopy(tmp, src, dst string) error {
	if err := renameFn(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("同一ディレクトリ内での rename に失敗しました: %w", err)
	}
	// staging 側は消す。残すと次回の起動でまた同じ版を入れ替えようとします。
	_ = os.Remove(src)
	return nil
}

// copyExecutable は実行可能ビットを立てて中身を写し、fsync してから閉じます。
// 返すのは写した中身の SHA-256（16 進）です。
// **fsync を省くと、電源断のあとに 0 バイトのエージェントが残ります。**
func copyExecutable(src, dst string) (string, error) {
	in, err := os.Open(src)
	if err != nil {
		return "", fmt.Errorf("新しいバイナリを開けません: %w", err)
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
	if err != nil {
		return "", fmt.Errorf("置き換え先を作成できません: %w", err)
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(out, h), in); err != nil {
		out.Close()
		return "", fmt.Errorf("新しいバイナリの書き出しに失敗しました: %w", err)
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return "", fmt.Errorf("新しいバイナリの同期に失敗しました: %w", err)
	}
	if err := out.Close(); err != nil {
		return "", fmt.Errorf("新しいバイナリの書き込みを閉じられません: %w", err)
	}
	// O_CREATE のモードは umask に削られるので、明示的に立て直します。
	if err := os.Chmod(dst, 0o755); err != nil {
		return "", fmt.Errorf("実行権限を付けられません: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// checkAndApplyUpdate reads {dataDir}/.update-pending, backs up the current binary,
// moves the new binary into place, and removes the marker file.
// It returns updated=true when a swap was performed.
// dataDir must be the directory the *agent* keeps its state in — the one the
// updater writes `.update-pending` into. It is NOT the binary's directory:
// under install.ps1 / install.sh the two are different (see config.DataDir).
func checkAndApplyUpdate(agentBin, dataDir string) (updated bool, err error) {
	markerPath := filepath.Join(dataDir, ".update-pending")

	data, err := os.ReadFile(markerPath)
	if os.IsNotExist(err) {
		return false, nil // no pending update — normal path
	}
	if err != nil {
		return false, fmt.Errorf("アップデートマーカーの読み込みに失敗しました: %w", err)
	}

	var marker updateMarker
	if err := json.Unmarshal(data, &marker); err != nil {
		return false, fmt.Errorf("アップデートマーカーのパースに失敗しました: %w", err)
	}

	newBin := marker.NewBinary
	if newBin == "" {
		newBin = filepath.Join(dataDir, "edr-agent.new")
	}

	if _, err := os.Stat(newBin); err != nil {
		return false, fmt.Errorf("新しいバイナリが見つかりません (%s): %w", newBin, err)
	}

	bakBin := backupBinPath(agentBin)

	slog.Info("アップデートを適用します",
		"version", marker.Version,
		"new_binary", newBin,
		"backup", bakBin,
	)

	// 1. 新しい中身を隣へ写して照合する。**今の本体に触る前に行う。** 取得時の
	//    検証は、別プロセスの起動をまたいで置かれていたファイルの、いまの中身を
	//    保証しない（ディスクの破損・書きかけ）。
	if marker.SHA256 == "" {
		slog.Warn("更新の印にダイジェストがありません（古いエージェントが書いたもの）。中身を照合せずに据えます",
			"version", marker.Version)
	}
	tmpBin, err := copyBeside(newBin, agentBin, marker.SHA256)
	if errors.Is(err, errStagedDigest) {
		// **印も片付ける。** 残すと毎回ここで転び、しかも updatePending が真の
		// ままになって、エージェントが殺されても改ざんとして記録されない。
		// 次の更新確認でエージェントが取り直す（回数の上限はエージェントが数える）。
		_ = os.Remove(newBin)
		if rmErr := os.Remove(markerPath); rmErr != nil {
			slog.Warn("アップデートマーカーの削除に失敗しました", "path", markerPath, "error", rmErr)
		}
	}
	if err != nil {
		return false, fmt.Errorf("新しいバイナリを用意できませんでした: %w", err)
	}

	// 2. Back up the current binary.
	if err := os.Rename(agentBin, bakBin); err != nil {
		_ = os.Remove(tmpBin)
		return false, fmt.Errorf("現在のバイナリのバックアップに失敗しました: %w", err)
	}

	// 3. Move the new binary into place.
	if err := installCopy(tmpBin, newBin, agentBin); err != nil {
		// Attempt to restore the backup so the agent isn't left missing.
		if restoreErr := os.Rename(bakBin, agentBin); restoreErr != nil {
			slog.Error("バイナリの復元に失敗しました — 手動での対応が必要です",
				"backup", bakBin, "error", restoreErr)
		}
		return false, fmt.Errorf("新しいバイナリの移動に失敗しました: %w", err)
	}

	// 4. Remove the marker so we don't attempt the swap again on the next restart.
	if err := os.Remove(markerPath); err != nil {
		slog.Warn("アップデートマーカーの削除に失敗しました", "path", markerPath, "error", err)
	}

	// 5. **入れ替えた事実を整合性ハッシュに反映します。**
	//
	// これを忘れると、次回起動で「エージェントバイナリの改ざんを検知しました」が
	// sev10 で上がります。AUTO_ISOLATE_MIN_SEVERITY=9 の環境では、
	// **更新した端末が自分自身を隔離します** —— 更新直後は、隔離を最も避けたい
	// 瞬間です。dataDir はエージェントが読む場所と同じでなければ意味がありません。
	if err := integrity.UpdateFor(dataDir, agentBin); err != nil {
		slog.Warn("整合性ハッシュの更新に失敗しました。次回起動で改ざん警報が上がります",
			"error", err)
	}

	slog.Info("バイナリのスワップが完了しました", "version", marker.Version)
	return true, nil
}

// updatePending reports whether the agent staged an update before exiting.
//
// **この 1 行が「攻撃で殺された」と「自分で更新して終了した」を分けます。**
// マーカーはエージェントが exit する直前に書き、watchdog はこの直後の
// ループ先頭で読んで消します。つまり終了を観測した時点では必ず残っています。
// **ウォッチドッグ更新のための終了も、同じく改ざんではありません。**
// エージェントは自分の更新だけでなく、ウォッチドッグの入れ替えを据えてもらう
// ためにも自分から終了します（据えられるのは、エージェントが走っていない
// ループ先頭だけなので）。ここで見る印を 1 つにしたままだと、**ウォッチドッグを
// 更新するたびに `agent_exited` が 1 件鳴ります。**
func updatePending(dataDir string) bool {
	for _, name := range []string{".update-pending", wdupdate.PendingMarker} {
		if _, err := os.Stat(filepath.Join(dataDir, name)); err == nil {
			return true
		}
	}
	return false
}

// shouldRollback reports whether the agent that just exited should be replaced
// by the backup taken at the last swap.
//
// 入れ替えの直後（updateStableThreshold 未満）に終了したら、新しい実体が
// 壊れているとみなして前の版へ戻す。**ただし、更新を用意して自分から
// 正常終了した場合は除く。** 新しい版は起動直後に「次の更新」を用意する
// ことがある —— 典型はウォッチドッグの入れ替えで、エージェントは
// ウォッチドッグを据えてもらうために exit 0 する（据えられるのは
// エージェントが走っていないループ先頭だけ）。これをクラッシュと読むと、
// 動いていた新しい版を捨てて古い版へ戻してしまう。
//
// 2026-10-06、1.4.21 → 1.4.25 で検証端末 2 台（ENDPOINT-01・ENDPOINT-02）とも
// 実測: 入れ替えの約 30 秒後に新しい agent がウォッチドッグの更新を用意して
// 終了 →「アップデート後にクラッシュを検出しました」で 1.4.21 へ戻り、
// 古い版がもう一度 1.4.25 を取りに行って、ようやく落ち着いた。同じログに
// 「更新を用意して終了しました。改ざんとしては記録しません」も出ており、
// 改ざん判定は正しく見分けていたのに、巻き戻しの判定だけが見ていなかった。
//
// 正常終了（err == nil かつ exit 0）に限るのは、印を書いたあとで落ちた
// 実体まで信用しないため。
func shouldRollback(wasUpdateRun bool, runDuration time.Duration, stagedUpdate bool, exitCode int, runErr error) bool {
	if !wasUpdateRun || runDuration >= updateStableThreshold {
		return false
	}
	if stagedUpdate && runErr == nil && exitCode == 0 {
		return false
	}
	return true
}

// rollbackUpdate restores the backup binary, replacing the (presumably broken) current one.
func rollbackUpdate(agentBin, dataDir string) {
	bakBin := backupBinPath(agentBin)
	slog.Warn("アップデート後にクラッシュを検出しました — バックアップから復元します",
		"backup", bakBin, "agent", agentBin)

	// Remove the broken new binary first (best-effort).
	_ = os.Remove(agentBin)

	if err := os.Rename(bakBin, agentBin); err != nil {
		slog.Error("ロールバックに失敗しました — 手動での対応が必要です",
			"backup", bakBin, "agent", agentBin, "error", err)
		return
	}
	// 戻した先も「今の中身」と一致させます。**戻したのに改ざん扱いされると、
	// 復旧させたはずの端末が隔離されます。**
	if err := integrity.UpdateFor(dataDir, agentBin); err != nil {
		slog.Warn("ロールバック後の整合性ハッシュ更新に失敗しました", "error", err)
	}

	slog.Info("ロールバックが完了しました。前のバージョンに戻りました")
}

// runSupervisor is the main supervision loop.
func runSupervisor(ctx context.Context, agentBin, configFile string, maxCrashes int) {
	// **updater が書く場所と同じ規則で決めます。** 以前はここが
	// filepath.Dir(agentBin) で、正しくインストールされた端末では
	// updater の書き先 (設定ファイルのディレクトリ) と一致しませんでした。
	dataDir := config.DataDir(configFile)

	// **据えたばかりの自分を、まず疑う。**
	//
	// ここに来られたということは起動はできている。観察中の 2 回目の起動なら、
	// 1 回目が生き延びなかったということなので前の版へ戻す（設計メモ §9-C）。
	// SCM への申告が要る Windows のために、サービス登録より後で呼ぶ。
	restored, watching, perr := checkProbation(dataDir)
	switch {
	case perr != nil:
		slog.Error("保護観察を確認できませんでした。現在の実体で続行します", "error", perr)
	case restored != "":
		if err := restartSelf(restored); err != nil {
			// 張り替えられなくても**ファイルは戻っている**ので、次に
			// systemd / SCM が起こしたときには前の版が上がる。
			slog.Error("戻した実体へ張り替えられません。次の起動で前の版が上がります", "error", err)
		}
		return
	default:
		// 観察中なら、生き延びたときに解く時計を仕掛ける。落ちれば時計も消える。
		armProbationRelease(dataDir, watching)
	}

	// **エージェントを起こす前に、既に走っているエージェントを片付ける。**
	//
	// ここに来るのは、SCM / systemd / launchd に起こされた直後か、自分を
	// 据え替えて張り替わった直後である。前者は「前のウォッチドッグが死んだ」
	// 場合を必ず含み、その子は親の死では死なない。
	reapOrphanAgent(dataDir)

	delay := minRestartDelay
	crashes := 0
	// wasUpdateRun is true when the immediately preceding agent launch followed a
	// binary swap, so that a quick crash triggers rollback rather than plain backoff.
	wasUpdateRun := false

	for {
		if ctx.Err() != nil {
			return
		}

		if maxCrashes > 0 && crashes >= maxCrashes {
			slog.Error("最大クラッシュ回数に達しました。ウォッチドッグを停止します",
				"crashes", crashes, "max", maxCrashes)
			return
		}

		// **自分の入れ替えを、エージェントを起動する前に済ませる。**
		//
		// この位置は「エージェントは終了済み、次のエージェントはまだ起動して
		// いない」瞬間である。動いているのは自分だけなので、据える相手
		// （＝自分自身）を誰も掴んでいない。
		if installed, err := applySelfUpdate(dataDir); err != nil {
			slog.Error("ウォッチドッグの自己更新に失敗しました。現在の実体で続行します", "error", err)
		} else if installed != "" {
			if err := restartSelf(installed); err != nil {
				// **張り替えに失敗した = まだ古い実体が動いている。**
				// ディスクだけ新しいまま放置すると、次に systemd/SCM が
				// 起こしたときに検査されていない実体が上がってくる。
				slog.Error("新しいウォッチドッグへ張り替えられませんでした。前の版へ戻します", "error", err)
				if rbErr := rollbackSelfUpdate(dataDir, installed); rbErr != nil {
					// **ここは自力で直せない。** 新しい実体がディスクに載ったまま、
					// それを検査した者がいない状態で残る。記録して、systemd/SCM に
					// 見つけてもらうしかない。
					slog.Error("ウォッチドッグの巻き戻しに失敗しました — 手動での対応が必要です",
						"error", rbErr)
				}
			} else {
				// **ここに来るのは Windows だけ。** Unix は syscall.Exec で
				// プロセスイメージごと入れ替わるので返らない。Windows は SCM へ
				// 「エラー終了」を申告済みで、復旧アクションが新しい実体を起こす。
				// エージェントを起動せずに監督を畳んで、プロセスを終わらせる。
				slog.Info("SCM による再起動を待ちます。監督を終了します")
				return
			}
		}

		// Check for a pending update and swap binaries before starting the agent.
		updated, updateErr := checkAndApplyUpdate(agentBin, dataDir)
		if updateErr != nil {
			slog.Warn("アップデートの適用中にエラーが発生しました。現在のバイナリで続行します", "error", updateErr)
		}
		wasUpdateRun = updated

		startedAt := time.Now()
		agentPID, exitCode, err := runAgent(ctx, agentBin, configFile)

		// Context cancelled = intentional shutdown
		if ctx.Err() != nil {
			return
		}

		runDuration := time.Since(startedAt)

		if err != nil {
			slog.Warn("エージェントプロセスが異常終了しました",
				"error", err,
				"exit_code", exitCode,
				"run_duration", runDuration.Round(time.Second),
			)
		} else {
			slog.Warn("エージェントプロセスが予期せず終了しました",
				"exit_code", exitCode,
				"run_duration", runDuration.Round(time.Second),
			)
		}

		// 更新を用意して自分から終了したか（下の改ざん判定でも使う）。
		stagedUpdate := updatePending(dataDir)

		// If the agent crashed quickly after an update swap, roll back to the
		// previous binary so the next iteration starts with the known-good version.
		rolledBack := shouldRollback(wasUpdateRun, runDuration, stagedUpdate, exitCode, err)
		if rolledBack {
			rollbackUpdate(agentBin, dataDir)
		}
		wasUpdateRun = false // rollback (or stability) resets the flag

		// Report the death as a tamper finding — the agent does not stop on its
		// own, so an exit the watchdog did not ask for is either an attack or a
		// crash, and both are things a SOC needs to see.
		//
		// Two exclusions keep the signal honest:
		//   - A post-update rollback is our own doing, not tampering.
		//   - In a crash loop every iteration would spool an identical finding and
		//     the spool cap would evict the first one, which is the only one that
		//     explains how the loop started. So report the first death and any
		//     death that follows a stable run, and stay quiet in between.
		//   - **更新のための意図的な終了は、改ざんではありません。** エージェントは
		//     更新を用意したあと os.Exit(0) して「ウォッチドッグによる再起動を待機」
		//     します（cmd/agent/main.go）。上のコメントは「エージェントは自分では
		//     止まらない」と書いていましたが、**この一点だけは自分から止まります。**
		//     除外しないと更新のたびに必ず 1 件鳴り、本物の強制終了を見分け
		//     にくくします（2026-09-01 に実測）。
		if !rolledBack && !stagedUpdate && (crashes == 0 || runDuration >= stableThreshold) {
			recordAgentDeath(configFile, agentPID, exitCode, err)
		}
		if stagedUpdate {
			slog.Info("エージェントは更新を用意して終了しました。改ざんとしては記録しません",
				"agent_pid", agentPID, "run_duration", runDuration.String())
		}

		crashes++

		// Reset backoff if the process ran stably for a while
		if runDuration >= stableThreshold {
			delay = minRestartDelay
			crashes = 1
			slog.Info("プロセスは安定して実行されていたためバックオフをリセットします")
		}

		slog.Info("エージェントを再起動します",
			"delay", delay,
			"attempt", crashes,
		)

		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}

		// Exponential backoff, capped at maxRestartDelay
		delay *= 2
		if delay > maxRestartDelay {
			delay = maxRestartDelay
		}
	}
}

// runAgent starts the agent subprocess and waits for it to exit.
// Returns (agent PID, exit code, error). error is nil for clean exits (even
// non-zero). The PID is reported so an unexpected death can be attributed to a
// concrete process in the tamper finding; it is 0 when the process never started.
func runAgent(ctx context.Context, agentBin, configFile string) (int, int, error) {
	args := []string{"--config", configFile}

	cmd := exec.CommandContext(ctx, agentBin, args...)
	// **子の出力を残します。**
	//
	// Go はパニックのスタックを stderr に書きます。slog には出ません。
	// ところがサービスとして動くと os.Stderr は捨てられるので、
	// **エージェントがパニックで死ぬと、その理由がどこにも残りません。**
	//
	// 検証端末で実測 (2026-09-01)。更新のたびに
	//
	//	exit status 2           ← Go のパニック（終了コード 2）
	//	exit status 0xc0000005  ← アクセス違反
	//
	// が交互に出ていましたが、`Application Error` イベントも無く、agent.log にも
	// 何も残っていませんでした。**落ちた理由を持っている唯一の出力を捨てていた**
	// ためです。
	out := agentOutput()
	cmd.Stdout = out
	cmd.Stderr = out
	cmd.Stdin = nil
	// Hand our PID to the agent so it can notice the supervisor disappearing.
	// Killing the watchdog first is what makes killing the agent stick, and the
	// agent is the only one of the pair still alive to report it.
	cmd.Env = append(os.Environ(), fmt.Sprintf("%s=%d", tamper.WatchdogPIDEnv, os.Getpid()))

	// **自分の場所を渡す。渡した場合だけ、エージェントは自分の更新を staging する。**
	//
	// これが「据える者がいるか」の唯一の判定になっている。据える実装を持たない
	// 古いウォッチドッグはこの変数を渡さないので、エージェントは置かない ——
	// 据える者がいないのに置かれたバイナリは、誰も消さないまま毎時ダウンロード
	// し直される残骸になる。自己更新を有効にしていない OS でも渡さない
	// （restartself_windows.go）。
	if ok, reason := selfUpdateSupported(); ok {
		if self, err := os.Executable(); err == nil {
			cmd.Env = append(cmd.Env,
				fmt.Sprintf("%s=%s", wdupdate.PathEnv, self),
				// 版も渡す。**サーバ表示のためだけ**で、更新の要否には使わない
				// （版を名乗れない実体が出回っていたため、判定はダイジェスト）。
				fmt.Sprintf("%s=%s", wdupdate.VersionEnv, version))
		} else {
			slog.Warn("[watchdog] 自分の実行ファイルの場所が分からず、自己更新を提供できません", "error", err)
		}
	} else {
		slog.Debug("[watchdog] 自己更新は無効です", "reason", reason)
	}

	// On Unix: put child in its own process group so signals
	// don't automatically propagate from terminal to child —
	// we want to control shutdown ourselves.
	setSysProcAttr(cmd)

	if err := cmd.Start(); err != nil {
		return 0, -1, fmt.Errorf("エージェントの起動に失敗しました: %w", err)
	}

	pid := cmd.Process.Pid
	slog.Info("エージェントプロセスを起動しました", "pid", pid)
	writeChildPID(pid)

	// Wait for context cancellation or process exit
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	select {
	case <-ctx.Done():
		// Graceful shutdown: send SIGTERM to child and wait up to 15s
		slog.Info("エージェントに終了シグナルを送信します", "pid", pid)
		gracefulStop(cmd)
		select {
		case err := <-done:
			return pid, exitCode(err), nil
		case <-time.After(15 * time.Second):
			slog.Warn("エージェントが応答しないため強制終了します")
			cmd.Process.Kill()
			<-done
			return pid, -1, nil
		}

	case err := <-done:
		return pid, exitCode(err), err
	}
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		return exitErr.ExitCode()
	}
	return -1
}

func writePID(path string) error {
	return os.WriteFile(path, []byte(strconv.Itoa(os.Getpid())), 0644)
}

// reapOrphanAgent は、このウォッチドッグの子ではないエージェントが走っていたら
// 止める。
//
// ## これが無いと何が起きたか（2026-09-16、WIN-ENDPOINT-01 で実測）
//
// `edr-watchdog` を `taskkill /F` で落とすと SCM の復旧アクションが新しい
// ウォッチドッグを起こす。そのとき**エージェントが 2 つ走った**:
//
//	edr-agent    3200 15:45:51   ← 殺した旧ウォッチドッグ 6508 の子。親の死後も生き残った
//	edr-agent    3272 15:47:28   ← 新ウォッチドッグ 3856 が新たに起こしたもの
//	edr-watchdog 3856 15:47:28
//
// main() は自分の PID ファイルを書いて監督ループに入るだけで、**既に走って
// いるエージェントを一切見ていなかった。** 孤児は誰も監督せず、自己更新も
// 届かず、同じエージェント ID でイベントとハートビートを二重に送り続ける。
//
// **監督者を先に落とすのは攻撃の定石**であり、SCM の復旧が動くのはまさに
// その後である。#1090 で入れた復旧設定が効いたときに、必ずこの筋を踏む。
//
// 「引き取る」ではなく「止めて起こし直す」を選んだ理由と、孤児が直前に上げる
// `watchdog_missing` と噛み合う理由は internal/agentlock.StopExisting にある。
func reapOrphanAgent(dataDir string) {
	out, err := agentlock.StopExisting(dataDir, agentlock.DefaultGrace)
	switch {
	case err != nil:
		// 止められなかった。**新しいエージェントは起こす。**孤児が残るのは
		// 悪いが、監視が止まるよりはましで、孤児側のロック取得が最後の砦に
		// なっている（cmd/agent/main.go）。
		slog.Error("既存のエージェントを止められませんでした。二重に走る可能性があります",
			"reason", out.Reason, "error", err)
	case out.Action == agentlock.ActionStopped:
		slog.Warn("監督下に無いエージェントを検出したため停止しました",
			"pid", orphanPID(out), "forced", out.Forced)
	case out.Action == agentlock.ActionRefused:
		// 誰を止めればよいかが確かめられなかった。**確かめられないものを
		// 殺さない**のは意図した振る舞いなので、記録して先へ進む。
		slog.Warn("既存のエージェントの停止を見送りました", "reason", out.Reason,
			"pid", orphanPID(out))
	default:
		slog.Debug("既存のエージェントはありません")
	}
}

func orphanPID(out agentlock.Outcome) int {
	if out.Holder == nil {
		return 0
	}
	return out.Holder.PID
}

// childPIDDir は edr-agent.pid を置くディレクトリ。main が --pidfile の
// ディレクトリに合わせる（台帳 P1-13: deb / rpm の unit は User=edr で、
// 既定の /var/run には書けない。unit は RuntimeDirectory を渡す）。
var childPIDDir = filepath.Dir(defaultPIDFile())

func writeChildPID(pid int) {
	path := filepath.Join(childPIDDir, "edr-agent.pid")
	_ = os.WriteFile(path, []byte(strconv.Itoa(pid)), 0644)
}

// ─── Platform defaults ────────────────────────────────────────

func defaultAgentBin() string {
	if runtime.GOOS == "windows" {
		return `C:\ProgramData\EDRAgent\edr-agent.exe`
	}
	return "/usr/local/bin/edr-agent"
}

func defaultConfigFile() string {
	if runtime.GOOS == "windows" {
		return `C:\ProgramData\EDRAgent\agent.toml`
	}
	return "/etc/edr/agent.toml"
}

func defaultPIDFile() string {
	if runtime.GOOS == "windows" {
		return `C:\ProgramData\EDRAgent\edr-watchdog.pid`
	}
	return "/var/run/edr-watchdog.pid"
}
