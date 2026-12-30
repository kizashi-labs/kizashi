package envcheck

// 共有ツリーの追従は、**同意を「誰に対してか」で持つ**こと。
//
// **実測 (2026-11-18)**: 当事者 4 名の同意を取り、直前に `--dry-run` を通し直して
// から `--allow-others`（真偽値）で流したところ、**実行の出力には 5 件目が
// 並んでいた**。真偽値の宣言は「聞いた」としか言えないので、聞いていない相手まで
// 同意済みに変えた。
//
// ★**その 5 件目は新しく起きたセッションではなかった。** 本人の報告では、作業用
// worktree が消えてハーネスが cwd を共有ツリーのルートへ付け替えた既存の
// セッションだった。**当事者の集合は、誰かが worktree を片付けるたびに、作業
// そのものとは無関係に増える。** だから「直前に --dry-run」では埋まらない。
//
// ここは `scripts/tests/shared-tree-sync-consent.sh` を走らせる薄い包み。
// **形のゲートにしなかった理由**: 守りたいのは「同意していない当事者が居たら
// 断る」という挙動で、書き方ではない。正規表現で `--allow-others=` の有無を
// 見る検査は、解釈を 1 行変えれば通る（台帳 P4-22 と同じ死角）。
//
// 中で何を測っているかはスクリプト側の冒頭に 8 件並べてある。使い捨ての
// リポジトリを建てるので、**本物の共有ツリーには触らない**。

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSharedTreeSyncRequiresNamedConsent(t *testing.T) {
	root := repoRootForDSNScan(t)
	script := filepath.Join(root, "scripts", "tests", "shared-tree-sync-consent.sh")

	bash, err := exec.LookPath("bash")
	if err != nil {
		// CI（ubuntu）では必ず在る。手元の Windows で無いときは測れないと言う。
		// **「bash が無い」を「意図どおり」と読まないこと。**
		t.Skipf("bash がありません（%v）。この検査は走っていません —— CI の "+
			"Server Tests (Go) では走ります", err)
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skipf("git がありません（%v）。この検査は走っていません", err)
	}

	cmd := exec.Command(bash, script)
	// スクリプトは自分の位置から scripts/ を解決する。cwd には依存しない。
	out, err := cmd.CombinedOutput()
	text := string(out)
	if err != nil {
		t.Errorf("共有ツリーの追従の同意の検査が落ちました（%v）。\n"+
			"**「同意を取っていない当事者が居たら断る」か「印を測る前に取る」が"+
			"壊れています。**\n%s", err, text)
		return
	}
	// 0 件でも緑に見える形を塞ぐ（走っていないのに通ったと読まない）。
	if !strings.Contains(text, "15 件すべて意図どおりです") {
		t.Errorf("検査が 8 件を走り切っていません。**0 件は緑ではありません**:\n%s", text)
	}
	if runtime.GOOS == "windows" {
		t.Logf("Windows で走りました（改行の警告が混ざります）:\n%s", text)
	}
}
