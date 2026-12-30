package main

// selfupdate.go — ウォッチドッグが自分自身を入れ替える。
//
// ## なぜウォッチドッグ自身がやるのか
//
// エージェントの更新は「エージェントが取ってきて、ウォッチドッグが据える」。
// ウォッチドッグの更新には、その「据える者」が上にいない。上にいるのは
// systemd / SCM だけで、彼らは「起動しない」ことは分かっても「前の版に戻す」
// ことはできない。
//
// 案は 4 つ比べた（docs/design/ウォッチドッグ自動更新_誰が入れ替えるか.md）。
// 選んだ理由は 1 つに絞れる ——
// **壊れたときに、壊れたことを見ている者が残るのはこの形だけ**だった。
//
//	エージェントに据えさせる: 据える主体も、確かめる主体も、その直後に消える。
//	ここ（自己入れ替え + re-exec): 張り替えに失敗しても**旧実体がメモリに残って
//	いる**ので、その場でファイルを戻して動き続けられる。
//
// ## 据える瞬間、誰も走っていない
//
// 呼ぶ場所は監督ループの先頭 —— エージェントは終了済み、次のエージェントは
// まだ起動していない。動いているのは自分だけである。
//
// ## それでも残る穴
//
// 張り替えが**成功した後**に新しい実体が落ちる場合は、こちらに手が無い
// （systemd は StartLimitBurst=5 で見放し、端末にはエージェントもウォッチドッグも
// 残らない —— 出荷 unit は 2026-09-27 に StartLimitIntervalSec=0 にしたので
// 見放しはしないが、壊れた実体を起こしては落とすだけなのは SCM と同じ。SCM は見放さず 60 秒ごとに起こし直し続けるが、壊れた実体では
// 起動と停止を繰り返すだけになる —— #1233 で「3 回で尽きる」は誤りと確認）。そこは据える前の
// `--selftest` で「壊れている・アーキが違う・0 バイト」を落とし、残りは
// 受け入れている。
//
// ## OS ごとの張り替え方（restartself_*.go）
//
//	Unix    syscall.Exec で自分を張り替える。PID が保たれる
//	Windows SCM へエラー終了を申告し、復旧アクションで起こし直してもらう。
//	        PID は変わり、無防備な窓が約 11 秒ある（2026-09-09 に実測）

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/edr-platform/agent/internal/wdupdate"
)

// selfExecutable / selftestRunner は os.Executable と runSelftest。
// **検査で差し替えます。** 素のままだと、この経路の検査は go test のバイナリを
// 自分自身と見なして入れ替えにかかります（差し替えなしで書ける形では
// ありません）。
var (
	selfExecutable = os.Executable
	selftestRunner = runSelftest
	// selfUpdateAllowed は OS ごとの可否（restartself_*.go）。
	// **据え付けの手順そのものは OS を問わず同じ**なので、検査ではここを開けて
	// 中身を見る。開けずに書くと、Windows で走らせたときに検査が丸ごと
	// 「未実装なので何もしない」を確かめるだけのものに化ける。
	selfUpdateAllowed = selfUpdateSupported
)

// selftestTimeout は新しい実体に自己申告させる待ち時間の上限。
// 起動して版を書いて終わるだけなので、これを超えるものは既に異常である。
const selftestTimeout = 20 * time.Second

// applySelfUpdate は staging されたウォッチドッグを自分の位置へ据える。
//
// 返り値は**据えた場所**。空文字なら何もしていない。**まだ再起動はしていない**ので、
// 呼び出し側が restartSelf(その場所) を呼ぶまで走っているのは古い実体。
//
// ★ **場所を返すことに意味がある。** 据えるとき、走っている実体は
// `edr-watchdog` → `edr-watchdog.bak` へ改名して退かす。Linux の
// `/proc/self/exe`（= `os.Executable()`）は**inode を追うので、その瞬間から
// `.bak` を指す**。つまり据えた後に `os.Executable()` で exec 先を決めると、
// **たった今退かした古い実体をもう一度起動する**。
//
// 2026-09-09、検証端末で実測した。入れ替え自体は成功して版も変わるのに、
// 32 秒周期で永久に繰り返す:
//
//	自己検査OK → 入れ替え → 再exec(.bak = 古い実体) → 子のエージェントには
//	`.bak` の場所が渡る → エージェントは「入っているのは古い」と判定 →
//	また staging → …（退避が .bak.bak.bak… と積み上がる）
//
// **単体検査では出ない。** os.Executable() を差し替えて固定していたので、
// 改名の影響を受けなかった。
func applySelfUpdate(dataDir string) (installedPath string, err error) {
	marker, err := wdupdate.ReadMarker(dataDir)
	if err != nil {
		// 印が壊れている。**残しておくと毎回同じ所で転ぶ**ので、片付けて
		// 記録に残す。エージェントが次に置き直せばよい。
		wdupdate.ClearStaged(dataDir, "")
		recordSelfUpdateFailure(dataDir, "", err.Error())
		return "", err
	}
	if marker == nil {
		return "", nil // 通常経路
	}

	if ok, reason := selfUpdateAllowed(); !ok {
		// ここに来るのは、据えられない OS でエージェントが置いた場合だけ
		// （通常はウォッチドッグが場所を教えないので置かれない）。置きっぱなしに
		// すると毎時ダウンロードし直す残骸になるので片付ける。
		wdupdate.ClearStaged(dataDir, marker.NewBinary)
		recordSelfUpdateFailure(dataDir, marker.SHA256, reason)
		return "", fmt.Errorf("この環境ではウォッチドッグの自己更新を行いません: %s", reason)
	}

	selfPath, err := selfExecutable()
	if err != nil {
		return "", fmt.Errorf("自分の実行ファイルの場所が分かりません: %w", err)
	}

	// 1. **staging されたものを、もう一度確かめる。**
	//    取得したのはエージェント、据えるのは自分で、その間ファイルは別プロセスの
	//    起動をまたいでディスクに置かれている。取得時の検証は、据える瞬間の
	//    中身を保証しない。
	got, err := wdupdate.FileSHA256(marker.NewBinary)
	if err != nil {
		return "", abandonSelfUpdate(dataDir, marker, fmt.Errorf("staging されたウォッチドッグを読めません (%s): %w", marker.NewBinary, err))
	}
	if !strings.EqualFold(got, marker.SHA256) {
		return "", abandonSelfUpdate(dataDir, marker, fmt.Errorf("staging されたウォッチドッグのダイジェストが印と一致しません: got sha256:%s want sha256:%s",
			got, marker.SHA256))
	}

	// 2. **据える前に走らせる。** 起動して自己申告できないものは据えない。
	//    ここで落とせるのは「壊れている・アーキが違う・0 バイト・実行権限が無い」。
	//    「起動はするが監督ループで落ちる」は落とせない（設計メモ §7-5）。
	if err := selftestRunner(marker.NewBinary); err != nil {
		return "", abandonSelfUpdate(dataDir, marker, fmt.Errorf("新しいウォッチドッグの自己検査に失敗しました: %w", err))
	}

	// 3. 今の実体を退かす。**Windows は実行中の .exe を削除できないが改名はできる。**
	bak := backupBinPath(selfPath)
	_ = os.Remove(bak)
	// 前回戻したときの残骸（Windows では実行中で消せなかったもの）をここで片付ける。
	_ = os.Remove(failedBinPath(selfPath))
	if err := os.Rename(selfPath, bak); err != nil {
		return "", abandonSelfUpdate(dataDir, marker, fmt.Errorf("今のウォッチドッグを退避できません: %w", err))
	}

	// 4. 据える。staging 先と設置先が同じファイルシステムとは限らないので
	//    moveIntoPlace を使う（#1076 の EXDEV と同じ理由。あれはエージェントの
	//    入れ替えで起きたが、同じ端末構成で自分の入れ替えでも起きる）。
	if err := moveIntoPlace(marker.NewBinary, selfPath, marker.SHA256); err != nil {
		if restoreErr := os.Rename(bak, selfPath); restoreErr != nil {
			// **ここだけは自力で戻せない。** 記録して、systemd/SCM に
			// 見つけてもらうしかない。
			slog.Error("ウォッチドッグの復元に失敗しました — 手動での対応が必要です",
				"backup", bak, "self", selfPath, "error", restoreErr)
		}
		return "", abandonSelfUpdate(dataDir, marker, fmt.Errorf("新しいウォッチドッグを据えられません: %w", err))
	}

	// 5. **据えたことは、まだ成功ではない。**
	//
	//    `--selftest` が拾えるのは「起動できない」まで。監督ループで落ちる実体は
	//    ここまで通る。据えた直後に落ちると systemd / SCM に見放されて端末から
	//    ウォッチドッグもエージェントも消える（設計メモ §9-C で実測）。
	//    観察を始めて、生き延びたときに初めて信用する。
	//
	//    ★ **ClearStaged であって Clear ではない。** 試行回数を消すのは観察を
	//    抜けたときだけ。ここで消すと、戻したあとエージェントが同じ相手をまた
	//    置き、また落ち、また戻す、を永久に繰り返す。
	wdupdate.ClearStaged(dataDir, marker.NewBinary)
	if perr := beginProbation(dataDir, bak, marker.SHA256, marker.Version); perr != nil {
		// 観察を始められないなら、据えたものを戻す。**観察なしで据えるのは、
		// この仕組みが無かった頃と同じ状態**であり、そこへ黙って戻らない。
		if rbErr := restoreFromBackup(selfPath, bak); rbErr != nil {
			slog.Error("観察を始められず、戻すこともできません — 手動での対応が必要です",
				"self", selfPath, "backup", bak, "error", rbErr)
		}
		recordSelfUpdateFailure(dataDir, marker.SHA256,
			fmt.Sprintf("保護観察を始められなかったため据え付けを取り消しました: %v", perr))
		return "", perr
	}
	_ = os.Remove(wdupdate.FailedPath(dataDir))
	slog.Info("ウォッチドッグを入れ替えました。自分を張り替えます",
		"version", marker.Version, "sha256", marker.SHA256,
		"installed", selfPath, "backup", bak,
		"probation", probationSettle.String())
	// **据えた場所を返す。** ここで os.Executable() を使わせない理由は関数の
	// コメントにある（この時点でそれは退避した古い実体を指している）。
	return selfPath, nil
}

// abandonSelfUpdate は「据えられなかった」ときの後始末をまとめる。
//
// 印と staging を片付けてから error を返す。**片付けないと毎回同じ所で転ぶ**が、
// 片付けたことを黙っていると「更新が入らないのに何も起きていないように見える」
// ので、必ず記録も残す。エージェント側の試行回数（ダイジェスト鍵）が、
// 置き直しの繰り返しを 3 回で止める。
func abandonSelfUpdate(dataDir string, m *wdupdate.Marker, err error) error {
	// **試行回数は消さない。** 消すと 3 回の歯止めが効かず、毎時「置いて、転ぶ」を
	// 繰り返す（歯止めが防ごうとしている状態そのもの）。
	wdupdate.ClearStaged(dataDir, m.NewBinary)
	recordSelfUpdateFailure(dataDir, m.SHA256, err.Error())
	return err
}

// rollbackSelfUpdate は据えたばかりの実体を退避から戻す。
//
// 呼ぶのは**張り替えに失敗したとき**だけ。その時点で動いているのは古い実体
// なので、ディスクだけ新しい状態で放置すると、次に systemd が起こしたときに
// 検査されていない実体が上がってくる。
//
// **失敗は error で返す。** ここでログを出して終わる形にもできるが、
// 巻き戻せなかった端末は「新しい実体がディスクに載ったまま、誰も検査していない」
// 状態であり、呼び出し側が知っておくべき事実である
// （agentcontract の「失敗を値で片付けている箇所」を増やさない形でもある）。
func rollbackSelfUpdate(dataDir, installedPath string) error {
	if installedPath == "" {
		return fmt.Errorf("戻す先が分かりません")
	}
	selfPath := installedPath
	bak := backupBinPath(selfPath)
	if _, err := os.Stat(bak); err != nil {
		return fmt.Errorf("退避したウォッチドッグがありません (%s): %w", bak, err)
	}
	_ = os.Remove(selfPath)
	if err := os.Rename(bak, selfPath); err != nil {
		return fmt.Errorf("退避 %s を %s へ戻せません: %w", bak, selfPath, err)
	}
	recordSelfUpdateFailure(dataDir, "", "張り替えに失敗したため、前のウォッチドッグへ戻しました")
	slog.Warn("ウォッチドッグを前の版へ戻しました", "self", selfPath)
	return nil
}

// runSelftest は新しい実体を子プロセスとして起動し、正常終了を確かめる。
func runSelftest(path string) error {
	ctx, cancel := context.WithTimeout(context.Background(), selftestTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, path, "--selftest") // #nosec G204 -- path は検証済みの staging 物
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w (出力: %s)", err, strings.TrimSpace(string(out)))
	}
	if len(strings.TrimSpace(string(out))) == 0 {
		// 何も名乗らずに 0 を返すものは、`--selftest` を知らない古い実体か、
		// 別のバイナリである。据えない。
		return fmt.Errorf("自己検査が何も出力しませんでした")
	}
	slog.Info("新しいウォッチドッグの自己検査に成功しました", "output", strings.TrimSpace(string(out)))
	return nil
}

// selfUpdateFailure は WatchdogFailedMarker の中身。
type selfUpdateFailure struct {
	SHA256 string `json:"sha256,omitempty"`
	Reason string `json:"reason"`
	At     string `json:"at"`
}

// recordSelfUpdateFailure は失敗を dataDir に残す。エージェントが起動時に拾う。
//
// **ウォッチドッグは自分でサーバへ送れない**（gRPC を持たない、tamper spool の
// コメントが書いているとおり）。改ざん所見のスプールへ相乗りさせることは
// しなかった —— あちらの型名は検知ルールが選択する語彙で、更新の失敗を混ぜると
// ルール側の意味が濁る。
func recordSelfUpdateFailure(dataDir, digest, reason string) {
	b, err := json.Marshal(selfUpdateFailure{
		SHA256: digest,
		Reason: reason,
		At:     time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return
	}
	if err := os.WriteFile(wdupdate.FailedPath(dataDir), b, 0o644); err != nil {
		slog.Warn("ウォッチドッグ更新の失敗を記録できませんでした", "error", err)
	}
}

// selftestOutput は --selftest が出す 1 行。
//
// 版とダイジェストを名乗る。**この出力があること自体が検査の合否**なので、
// 内容を増やすときも「起動できなければ出せない」性質は保つこと。
func selftestOutput() string {
	line := fmt.Sprintf("edr-watchdog %s", version)
	if exe, err := selfExecutable(); err == nil {
		if sum, err := wdupdate.FileSHA256(exe); err == nil {
			line += " sha256:" + sum
		}
		line += " path:" + filepath.Clean(exe)
	}
	return line
}
