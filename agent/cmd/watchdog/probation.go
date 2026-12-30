package main

// probation.go — 据えたばかりのウォッチドッグを、しばらく信用しない。
//
// 設計メモ §9-C で実測した穴を塞ぐ。`--selftest` を通るのに監督ループで落ちる
// 実体を据えると、**5 秒で端末にウォッチドッグもエージェントも残らない**。
// 戻す材料は隣にあるのに、使う主体がいなかった。
//
// ここでは新しい実体自身に、起動のたびに「自分は据えられたばかりか」を
// 確かめさせる。2 回目の起動でまだ観察中なら、**自分が安定していない証拠**
// なので前の版へ戻す。

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/edr-platform/agent/internal/wdupdate"
)

const (
	// probationMaxStarts は、観察下で許す起動回数。これに達したら戻す。
	//
	// **2 でなければならない（Windows の実測による）。** 出荷している復旧
	// アクションは 3 回きり（10s / 30s / 60s、reset 86400）で、据え付け後の
	// 経過はこう進む:
	//
	//	据えて自分からエラー終了     → 復旧 1 回目: 新しい実体が起動 (Starts=1)
	//	新しい実体が落ちる           → 復旧 2 回目: 新しい実体が起動 (Starts=2) → 戻す
	//	戻してエラー終了             → 復旧 3 回目: 戻した実体が起動
	//
	// **3 にすると復旧アクションを使い切り、戻した実体を起こす回が無くなる。**
	// Linux は syscall.Exec で PID を保つため systemd の再起動をほとんど
	// 消費せず余裕があるが、少ない方に合わせる。
	probationMaxStarts = 2

	// probationSettle は「生き延びた」と見なすまでの時間。
	//
	// 見ているのは**ウォッチドッグ自身**の生存であって、エージェントの
	// 安定ではない。塞ごうとしているのは「据えた実体がすぐ落ちる」形なので、
	// 落ちずにこれだけ動けたなら、その形ではない。
	probationSettle = 60 * time.Second
)

// failedBinPath は、戻すときに退かす先。
//
// **Windows は実行中の .exe を削除できないが改名はできる。** 戻すには自分を
// どかす必要があるので、消さずに名前を変えて残す。次に据えるときに消す。
func failedBinPath(selfPath string) string {
	if runtime.GOOS == "windows" {
		return selfPath[:len(selfPath)-len(filepath.Ext(selfPath))] + ".failed.exe"
	}
	return selfPath + ".failed"
}

// beginProbation は据えた直後に観察を始める。
//
// **試行回数 (.watchdog-update-attempts) をここで消してはいけない。** 消すと、
// 戻したあとエージェントが同じ相手をまた置き、また落ち、また戻す、を永久に
// 繰り返す。3 回の歯止めは観察を抜けるまで持ち続ける。
func beginProbation(dataDir, backup, digest, version string) error {
	return wdupdate.WriteProbation(dataDir, &wdupdate.Probation{
		Backup:      backup,
		SHA256:      digest,
		Version:     version,
		InstalledAt: time.Now().UTC().Format(time.RFC3339),
		Starts:      0,
	})
}

// checkProbation は起動のたびに呼ぶ。
//
// 返り値が空でなければ**戻した**という意味で、その場所へ張り替えるのは
// 呼び出し側（restartSelf）。ここで張り替えないのは、Windows では SCM への
// 申告が要り、その可否がサービス登録の後でしか分からないためである。
// watching が非 nil なら観察は続いている（呼び出し側が解除の時計を仕掛ける）。
//
// ★ **印を読むのはここ 1 箇所だけにしてある。** 解除側でもう一度読むと、
// そこで読み取り失敗を握って return するしかなくなる —— この repo の台帳が
// 数えている「失敗を値で片付ける」形が 2 箇所増える。読んだものを渡す。
func checkProbation(dataDir string) (restored string, watching *wdupdate.Probation, err error) {
	p, err := wdupdate.ReadProbation(dataDir)
	if err != nil {
		// 印が壊れている。**残すと毎回ここで転ぶ**ので片付ける。観察は
		// 解けるが、据えた実体はそのまま動き続ける（戻す先が分からない以上、
		// それ以外にできることが無い）。
		wdupdate.ClearProbation(dataDir)
		return "", nil, err
	}
	if p == nil {
		return "", nil, nil // 通常経路
	}

	p.Starts++
	if p.Starts < probationMaxStarts {
		// 1 回目。**まだ何も分からない。** 数えたことだけ残して先へ進む。
		if err := wdupdate.WriteProbation(dataDir, p); err != nil {
			// 数えられないなら観察は成り立たない。**黙って続けない。**
			return "", nil, err
		}
		slog.Info("据えたばかりのウォッチドッグを観察しています",
			"starts", p.Starts, "max", probationMaxStarts,
			"settle", probationSettle.String(), "backup", p.Backup)
		return "", p, nil
	}

	// **2 回目の起動が来た = 1 回目が生き延びなかった。**
	// 生き延びていれば releaseProbation が印を消しているので、ここには来ない。
	selfPath, err := selfExecutable()
	if err != nil {
		wdupdate.ClearProbation(dataDir)
		return "", nil, fmt.Errorf("戻す先を決められません（自分の実行ファイルの場所が分かりません）: %w", err)
	}
	if err := restoreFromBackup(selfPath, p.Backup); err != nil {
		// 戻せない。**観察は解く** —— 解かないと起動のたびにここへ来て、
		// 戻せないまま同じ失敗を繰り返す。据えた実体で動き続けるしかない。
		wdupdate.ClearProbation(dataDir)
		recordSelfUpdateFailure(dataDir, p.SHA256,
			fmt.Sprintf("据えたウォッチドッグが安定せず、前の版へも戻せませんでした: %v", err))
		return "", nil, err
	}

	wdupdate.ClearProbation(dataDir)
	// **記録を残す。** これが無いと、端末が丸ごと落ちたことがサーバから
	// 「オフラインになった」としか見えない（§9-C で塞ぎたかったのはここ）。
	recordSelfUpdateFailure(dataDir, p.SHA256,
		fmt.Sprintf("据えたウォッチドッグ (%s) が起動後に安定しなかったため、前の版へ戻しました", p.Version))
	slog.Warn("据えたウォッチドッグが安定しませんでした。前の版へ戻します",
		"version", p.Version, "sha256", p.SHA256, "starts", p.Starts, "self", selfPath)
	return selfPath, nil, nil
}

// releaseProbation は「生き延びた」と判断して観察を解く。
//
// ここで初めて試行回数を消す。**据えたことではなく、生き延びたことが成功**
// である。
//
// p は checkProbation が読んだもの。ここで読み直さないのは、読み取りに失敗
// したときに握って戻るしかなくなるため（関数コメント参照）。
func releaseProbation(dataDir string, p *wdupdate.Probation) {
	if p == nil {
		return
	}
	wdupdate.ClearProbation(dataDir)
	_ = os.Remove(wdupdate.AttemptsPath(dataDir))
	slog.Info("据えたウォッチドッグが安定しました。観察を解きます",
		"version", p.Version, "sha256", p.SHA256, "settled_after", probationSettle.String())
}

// armProbationRelease は、観察中なら probationSettle 後に解く時計を仕掛ける。
//
// **落ちたらこの時計も一緒に消える**ので、生き延びたときだけ解ける。
func armProbationRelease(dataDir string, p *wdupdate.Probation) {
	if p == nil {
		return
	}
	time.AfterFunc(probationSettle, func() { releaseProbation(dataDir, p) })
}

// restoreFromBackup は退避を自分の位置へ戻す。
//
// **自分を消してから置くことはできない**（Windows は実行中の .exe を削除
// できない）。改名して退かし、空いた場所へ退避を戻す。
func restoreFromBackup(selfPath, backup string) error {
	if _, err := os.Stat(backup); err != nil {
		return fmt.Errorf("退避したウォッチドッグがありません (%s): %w", backup, err)
	}
	failed := failedBinPath(selfPath)
	_ = os.Remove(failed)
	if err := os.Rename(selfPath, failed); err != nil {
		return fmt.Errorf("安定しなかった実体を退かせません: %w", err)
	}
	if err := os.Rename(backup, selfPath); err != nil {
		// 戻せなかった。**退かしたものを元に戻す** —— そうしないと、その場所に
		// 何も無い状態で systemd / SCM が起こしにくる。
		if undo := os.Rename(failed, selfPath); undo != nil {
			slog.Error("ウォッチドッグの位置が空のままです — 手動での対応が必要です",
				"self", selfPath, "moved_to", failed, "error", undo)
		}
		return fmt.Errorf("退避 %s を %s へ戻せません: %w", backup, selfPath, err)
	}
	// Windows では実行中なので消えない。残っても次に据えるときに消える。
	_ = os.Remove(failed)
	return nil
}
