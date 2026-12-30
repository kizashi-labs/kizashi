package srcscan

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// **注記で満たせる走査ゲートを増やさないこと。**
//
// ソースの全文で「この文字列が在ること」を確かめる検査は、**注記に同じ
// 文字列があれば満たされる。**
//
// **実証 (2026-11-06)**: `agentdist.TestComposeMountsThePersistentDownloadDir` は
// `docker-compose.yml` に `:/downloads` があることだけを見ていた。本物のマウント
// 行を消し、注記に文字列だけ残したところ **緑のまま**だった。消えると「署名しても
// 次のデプロイで自動更新が 404 に戻る」と、その検査自身の注記が書いている箇所である。
//
// 一度に移すのは無理なので、**上限で止めて段階的に下げる**
// （`answered_with_a_value_test.go` が continue 364 箇所でやっているのと同じ）。
//
// 新しく書くときは `srcscan.ReadCode` / `srcscan.Code` を通すこと。**上限を
// 上げてはいけない** —— 上げると、この検査は「増えていないこと」を言わなくなる。
//
// 台帳は docs/debt/P4.md の P4-22。
// 190 → 188 (2026-11-11): hunt_scheduler の旧経路の検査（コメントも読む素の
// strings.Contains 3 本）を srcscan.ReadCode で読む 1 本に替えた分（#1866）。
// 188 → 185 (2026-12-08): nta_flow_is_measured_test の本文を srcscan.Code で
// 読むようにした分（台帳 P3-7）。
// 185 → 155 (2026-12-08): 既存の 30 本（27 ファイル）を srcscan.ReadCode / Code へ
// 移した分。代表 5 本は「本物の行を消し、注記に同じ文字列だけ残す」変異で、
// 移す前は緑・移した後は赤になることを確かめた（台帳 P4-22）。
// 155 → 144 (2026-12-08): **数え方を名前から由来へ替えた**（gates_origin_test.go）。
// 同じ main を数え直すと 216 件だった —— ソースを読んでいないもの（HTTP 応答・
// 関数が組んだ文字列・一時ファイル）が外れ、5 つ以外の名前で生のファイルを見て
// いたものとヘルパ経由のものが入った。そこからヘルパ 16 個と、直読みの照合を
// 持つ 5 ファイルを srcscan 経由に直して 144。**数え方を替えても上限は上げていない**（155 以下まで
// 移してから下げた）。内訳は台帳 P4-22。
// 144 → 56 (2026-12-09): 48 ファイルの直読み・ヘルパを srcscan.ReadCode / Code /
// CodeLines へ移した分。代表 3 本（Go のスケジューラ・Go のハンドラ・Prometheus の
// YAML）は「本物の行を注記にし、同じ文字列だけ残す」変異で、移す前は緑・移した後は
// 赤になることを確かめた。Markdown を読む照合（ライセンス条項など）は移していない
// （srcscan は `#` と `*` で始まる行を落とすので、見出しと箇条書きが消える）。台帳 P4-22。
// 56 → 21 (2026-12-09): 1 ファイル 1 件ずつ残っていた照合のうち 34 ファイルを
// srcscan へ移した分。代表 3 本（compose の YAML・Go の中の SQL・Go の関数本体）は
// 同じ変異で、移す前は緑・移した後は赤になることを確かめた。残り 21 件は
// srcscan では壊れるもの（Markdown・YAML として読むもの・行番号つきの行ループ）か
// 数え過ぎ（試験が書いたファイル・LIKE の模倣）。内訳は台帳 P4-22。
// 21 → 3 (2026-12-09): srcscan に拡張子ごとの注記（CodeOf / CodeLinesOf /
// ReadCodeOf。Markdown は <!-- -->、YAML・シェルは #、SQL は --、PowerShell は
// # と <# #>）を足し、17 件を移した分。代表 2 本（ライセンス条項・台帳の索引。
// どちらも Markdown）は「本文の語を注記にだけ残す」変異で、移す前は緑・移した後は
// 赤になることを確かめた。残り 4 件は移すと意味が変わるもの（試験が書いた JSON・
// DB の LIKE の模倣・注記の形の例そのものが中身の .env.example・注記の中の引用こそを
// 確かめる台帳の引用検査）。内訳は台帳 P4-22。
// 4 → 1 (2026-12-10): 3 件を、注記で満たせない形ではなく**より正しい照合**に
// 替えた分。release.json は構造で読んで artifacts の名前を見る。LIKE の模倣は
// PostgreSQL と同じ判定（`_` は任意の 1 文字、`\` は次の文字そのもの）にした ——
// strings.Contains は `'%config\SYSTEM%'` を本番と違う行に当てていた。
// `.env.example` は名前に触れた行ではなく代入の行（注記で置いた例を含む）を求める。
// 残る 1 件は台帳の引用検査で、**注記の中の引用こそが対象**なので注記を落とせない
// （落とすと壊れた引用を見なくなる。#2350 のレビュー指摘）。台帳 P4-22。
const unsafeWholeBodyChecksCeiling = 0

// countUnsafeGates は、server/ 配下の試験ファイルを**パッケージ（ディレクトリ）
// ごとに**解析し、ファイルの生の中身に対する `if !strings.Contains(…)` を数えます。
//
// パッケージ単位にするのは、ヘルパが別のファイルにあるからです
// （`routeRegistrationSources` は route_sources_test.go にあり、呼ぶ側は
// criticality_*_test.go にある）。
func countUnsafeGates(t *testing.T, root string) (total, scanned int, where []string) {
	t.Helper()
	dirs := map[string][]string{}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".claude", "node_modules", "vendor", "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(d.Name(), "_test.go") {
			dirs[filepath.Dir(path)] = append(dirs[filepath.Dir(path)], path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("走査できない: %v", err)
	}
	keys := make([]string, 0, len(dirs))
	for k := range dirs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, dir := range keys {
		fset := token.NewFileSet()
		// 同じディレクトリに `x` と `x_test` が並ぶので、パッケージ名で分ける。
		byPkg := map[string][]*ast.File{}
		names := map[*ast.File]string{}
		for _, p := range dirs[dir] {
			// 注記は読まない（mode 0）。照合の対象を辿るのに注記は要らない。
			f, perr := parser.ParseFile(fset, p, nil, 0)
			if perr != nil {
				// **読めないものを「指摘なし」に混ぜない。**
				t.Errorf("%s を parse できません: %v", p, perr)
				continue
			}
			byPkg[f.Name.Name] = append(byPkg[f.Name.Name], f)
			names[f] = p
		}
		for _, files := range byPkg {
			scanned += len(files)
			a := newOriginAnalysis(fset, files)
			for _, f := range files {
				lines := a.unsafeGates(fset, f)
				if len(lines) == 0 {
					continue
				}
				total += len(lines)
				rel, _ := filepath.Rel(root, names[f])
				where = append(where, fmt.Sprintf("%s (%d) 行 %v", filepath.ToSlash(rel), len(lines), lines))
			}
		}
	}
	sort.Strings(where)
	return total, scanned, where
}

func TestNoNewGatesThatACommentCanSatisfy(t *testing.T) {
	root := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("server/ の根が見つからない: %v", err)
	}

	total, scanned, worst := countUnsafeGates(t, root)
	if scanned == 0 {
		t.Fatal("1 本も走査していない。走査範囲が壊れている（0 件は緑ではない）")
	}
	t.Logf("走査した試験: %d / 注記で満たせる検査: %d 件・%d ファイル（上限 %d）",
		scanned, total, len(worst), unsafeWholeBodyChecksCeiling)
	if testing.Verbose() {
		for _, w := range worst {
			t.Log("  " + w)
		}
	}

	if total > unsafeWholeBodyChecksCeiling {
		show := worst
		if len(show) > 10 {
			show = show[len(show)-10:]
		}
		t.Errorf("注記で満たせる検査が %d 件に増えています（上限 %d）。\n"+
			"新しい走査は srcscan.ReadCode / srcscan.Code を通してください"+
			"（注記を落とした中身を見ます）。ヘルパで読むなら、ヘルパの中で通してください。\n"+
			"**上限を上げないこと。** 上げると、この検査は「増えていないこと」を"+
			"言わなくなります。\n  %s",
			total, unsafeWholeBodyChecksCeiling, strings.Join(show, "\n  "))
	}
	// 下がったら上限も下げる。下げ忘れると、次に増えても気づけない。
	if total < unsafeWholeBodyChecksCeiling {
		t.Errorf("%d 件に減りました。上限を %d へ下げてください"+
			"（下げないと、次に増えても気づけません）。", total, total)
	}
}
