package envcheck

// **`scripts/` の道具は、手元（Windows の cp932）でも流せること。**
//
// CLAUDE.md は「CI の往復を 1 回に減らすため、手元でゲートを回せ」と言って
// いる。ところが出力はほぼ日本語なので、`—`（em dash）のような cp932 に無い
// 文字を 1 つ出した瞬間に `UnicodeEncodeError` で落ちる。
//
// **これは表示の問題ではない。** 検査そのものは通っているのに非ゼロで終わる
// ので、**「手元で回したら赤だった」と読める**（落ちた位置が検査の前なら逆に
// 「緑」と読める経路もある）。実測 (2026-11-16): 8 本が print に cp932 で
// 出せない文字を持ち、うち 4 本はその場で落ちた:
//
//	check_action_pins.py       ok の行で落ちる（検査は通っている）
//	check_doc_links.py         同じ
//	check_env_example.py       同じ
//	check_prometheus_rules.py  同じ
//
// 直し方は repo に既にあった（`check_stuck_lane.py` ほか 6 本）。import の
// 後で `sys.stdout` / `sys.stderr` を utf-8 に張り替える 6 行である。
//
// ★**共通モジュールに出せない。** CI は `python3 -I` で流すので、兄弟
// モジュールの import が通らない（`-I` は `-P` を含む。実測:
// `ModuleNotFoundError: No module named '_probe_mod'`、素の `python3` では
// 通る）。**だからこの 6 行は重複しているのが正しい。まとめないこと。**
//
// この検査の限界: 見ているのは「`print(` を呼ぶなら張り替えがあること」と
// いう**形**だけ。`sys.stdout.write` だけを使う道具や、`reconfigure` を
// 書いたが効かない引数で呼ぶ道具は通る。

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// print( の呼び出し。`sprint(`・`pprint(`・`.print(` を拾わない。
var reBarePrint = regexp.MustCompile(`(^|[^\w.])print\(`)

// 走査が壊れたときに 0 件を「全部守られている」と読まないための下限。
// 実測 2026-11-16: scripts/*.py は 52 本、うち print するものが 33 本。
const (
	pyFileFloor  = 40
	pyPrintFloor = 25
)

func TestScriptsWithPrintReconfigureStdout(t *testing.T) {
	root := repoRoot(t)
	dir := filepath.Join(root, "scripts")

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("scripts/ を読めません: %v", err)
	}

	var nPy, nPrint int
	var missing []string

	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".py") {
			continue
		}
		nPy++
		path := filepath.Join(dir, e.Name())
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s を読めません: %v", e.Name(), err)
		}
		src := string(raw)
		if !reBarePrint.MatchString(src) {
			continue
		}
		nPrint++
		// 張り替えの形: reconfigure と sys.stdout の両方があること。
		if strings.Contains(src, "reconfigure") && strings.Contains(src, "sys.stdout") {
			continue
		}
		missing = append(missing, e.Name())
	}

	if nPy < pyFileFloor || nPrint < pyPrintFloor {
		t.Fatalf("scripts/*.py を %d 本・print するものを %d 本しか読めていません"+
			"（下限 %d / %d、実測 52 本 / 33 本）。**走査が壊れています** —— "+
			"この状態の 0 件は「全部守られている」ではありません",
			nPy, nPrint, pyFileFloor, pyPrintFloor)
	}

	if len(missing) > 0 {
		t.Errorf("print する道具のうち %d 本が stdout を utf-8 に張り替えていません: %v\n\n"+
			"手元（cp932）で流すと、検査が通っていても最後の表示で "+
			"UnicodeEncodeError になり、非ゼロで終わります。"+
			"import の後に次の 6 行を入れてください（`check_stuck_lane.py` と同じ形）:\n\n"+
			"\tfor _s in (sys.stdout, sys.stderr):\n"+
			"\t    try:\n"+
			"\t        _s.reconfigure(encoding=\"utf-8\")\n"+
			"\t    except (AttributeError, ValueError):\n"+
			"\t        pass\n\n"+
			"★共通モジュールにまとめないこと —— CI は `python3 -I` で流すので "+
			"兄弟モジュールの import が通りません。",
			len(missing), missing)
	}
}
