package envcheck

// **worktree のパスを空白で切らない。**
//
// `git worktree list --porcelain` の行は `worktree <パス>` で、パスは空白を
// 含みうる。`awk '{print $2}'` で取ると最初の 1 語しか取れず、**失敗が静かに
// 外側へ漏れる**。2026-11-12 に空白を含むパス（`repo with spaces`）で 4 本の
// 道具を流して測った旧実装の挙動:
//
//	worktree-audit.sh      worktree が 1 つあるのに「worktree 0 個」と報告
//	worktree-remove.sh     「ディレクトリがありません」で撤去できない（rc=2）
//	shared-tree-sync.sh    未コミットの作業があるのに通した（rc=0。fail-open）
//	worktree-claim.sh      **「印を取りました」と報告しながら、印をリポジトリの
//	                       外（切れたパス）に作る** —— リポジトリの中からは
//	                       見えないので、2 つのセッションが同じ印を取れる
//
// いちばん重いのは最後の 2 つで、どちらも**成功と報告しながら保証を失う**。
//
// この検査の限界: 見ているのは `awk` で 2 番目の欄を取る形だけ。別の書き方で
// 同じことをすれば通る（`cut -d' ' -f2` など）。**形のゲートなので、意図では
// なく書き方を見ている。**

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// worktree のパスを awk の $2 で取る形。`print $2` と `{w=$2}` の両方を見る。
var worktreePathBySecondField = regexp.MustCompile(`awk[^\n]*/\^worktree /\{[^}]*\$2`)

func TestWorktreeToolsDoNotSplitPathOnSpace(t *testing.T) {
	root := repoRootForDSNScan(t)
	dir := filepath.Join(root, "scripts")

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("scripts/ を読めません: %v", err)
	}

	var scanned int
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sh") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("%s を読めません: %v", e.Name(), err)
		}
		scanned++
		// 注記の行は srcscan で落とす（シェルなので `#` の行だけ。`--` の継続行は残る）。
		for _, ln := range srcscan.CodeLinesOf(p, b) {
			line := ln.Text
			if !strings.Contains(line, "worktree") {
				continue
			}
			if worktreePathBySecondField.MatchString(line) {
				t.Errorf("scripts/%s:%d が worktree のパスを awk の $2 で取っています。\n"+
					"  空白を含むパスで最初の 1 語しか取れず、失敗が静かに外へ漏れます。\n"+
					"  行: %s\n"+
					"  直し方: sed -n 's/^worktree //p'（1 行なら | head -1）、\n"+
					"          awk の中なら substr($0, 10)",
					e.Name(), ln.No, strings.TrimSpace(line))
			}
		}
	}

	// ★**走査した本数を確かめる。** scripts/ の場所が変わって 0 本になると、
	// この検査は「指摘なし」で緑になる（走査範囲がゲートそのもの）。
	if scanned < 4 {
		t.Fatalf("scripts/ の .sh を %d 本しか走査していません（4 本以上あるはず）。"+
			"検査の走査範囲が壊れています", scanned)
	}
}
