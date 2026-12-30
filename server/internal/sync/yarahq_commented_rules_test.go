package sync

import (
	"strings"
	"testing"
)

// 注記で無効化されたルール（`/* rule X { … } */`）の見出しで行を切らないこと。
//
// 以前は見出しの正規表現だけで切ったので、packers/packer.yar の
//
//	rule Borland { … }
//	// 20150909 - Issue #39 - Commented because of High FP rate
//	/*
//	rule Borland_C_Borland_Builder: PEiD { … }
//	… */
//
// で Borland の本文が開いた `/*` で終わり、無効化されたルールが余った `*/` を
// 抱えて行になった。端末は一式を 1 本に連結して読むので、依存順に並べた一式で
// Borland の `/*` が後ろの 181 本の見出しを次の `*/` まで注記にし、SharedStrings
// （MALW_LURK0.yar）が消えて LURK0・CCTV0 が未評価になった（2026-12-08 実測）。
// 公開ルールの 7 ディレクトリで、開いた `/*` で終わる本文が 28 本、余った `*/` を
// 含む本文が 29 本あった。

const commentedRulesYar = `/*
    ファイル先頭の注記。rule Header_In_Comment { condition: true } は見出しではない
*/
import "pe"

rule Borland
{
	strings:
		$patternBorland = "Borland" wide ascii
	condition:
		$patternBorland
}

// 20150909 - Issue #39 - Commented because of High FP rate
/*

rule Borland_C_Borland_Builder: PEiD
{
    strings:
        $a = { 3B CF 76 }
    condition:
        $a
}

rule Borland_Cpp: PEiD
{
    condition:
        true
}
*/

rule After_Comment
{
	strings:
		$re = /a\/*b/
		$s = "/* not a comment */"
	condition:
		any of them
}
// 後ろの注記
`

func TestParseYARARulesSkipsRuleHeadersInsideComments(t *testing.T) {
	rs := parseYARARules([]byte(commentedRulesYar), "packers/packer.yar", true)
	byName := map[string]string{}
	var names []string
	for _, r := range rs {
		byName[r.Name] = r.Content
		names = append(names, r.Name)
	}

	for _, n := range []string{"Header_In_Comment", "Borland_C_Borland_Builder", "Borland_Cpp"} {
		if _, ok := byName[n]; ok {
			t.Errorf("注記の中のルール %s を行として取り込みました（%v）", n, names)
		}
	}
	for _, n := range []string{"Borland", "After_Comment"} {
		if _, ok := byName[n]; !ok {
			t.Fatalf("%s を取り込んでいません（%v）", n, names)
		}
	}

	// 各行は自分の閉じ括弧で終わる（注記を次の見出しまで引きずらない）。
	for n, c := range byName {
		if !strings.HasSuffix(c, "}") {
			t.Errorf("%s の本文が閉じ括弧で終わっていません:\n%s", n, c)
		}
	}
	if c := byName["Borland"]; strings.Contains(c, "/*") || strings.Contains(c, "Issue #39") {
		t.Errorf("Borland の本文に後ろの注記が残っています（一式で後ろの行を飲み込む）:\n%s", c)
	}
	// 文字列・正規表現の中の /* */ は注記ではない（本文を途中で切らない）
	if c := byName["After_Comment"]; !strings.Contains(c, `"/* not a comment */"`) || !strings.Contains(c, "any of them") {
		t.Errorf("After_Comment の本文が欠けています:\n%s", c)
	}
}

// 文字列の定義の右辺でない `/` を正規表現の始まりと読まないこと（Codex の指摘）。
// 読むと、続く `//` 注記の中の `/*` を開いた注記とみなし、後ろの見出しを隠す。
func TestParseYARARulesSlashOutsideRegexDoesNotHideNextRule(t *testing.T) {
	src := "rule First { condition: filesize / 2 > 0 // bytes / divisor /* explanatory text\n}\n\nrule Second { condition: true }\n"
	rs := parseYARARules([]byte(src), "malware/x.yar", true)
	var names []string
	for _, r := range rs {
		names = append(names, r.Name)
	}
	if len(names) != 2 || names[0] != "First" || names[1] != "Second" {
		t.Fatalf("見出しを 2 つとも見つけられません: %v", names)
	}
}

// `matches` の右辺の正規表現も正規表現として読むこと（Codex の指摘）。
func TestParseYARARulesRegexAfterMatches(t *testing.T) {
	src := "rule First { condition: \"a/b\" matches /a\\/*b/ }\n\nrule Second { condition: true }\n"
	rs := parseYARARules([]byte(src), "malware/x.yar", true)
	var names []string
	for _, r := range rs {
		names = append(names, r.Name)
	}
	if len(names) != 2 || names[0] != "First" || names[1] != "Second" {
		t.Fatalf("見出しを 2 つとも見つけられません: %v", names)
	}
}

// `=` と正規表現の間に注記があっても正規表現として読むこと（Codex の指摘）。
// 読まないと `\/*` を開いた注記とみなし、後ろの見出しを隠す。
func TestParseYARARulesCommentBetweenAssignAndRegex(t *testing.T) {
	src := "rule First { strings: $a = /* explanation */ /a\\/*b/ condition: $a }\n\nrule Second { condition: true }\n"
	rs := parseYARARules([]byte(src), "malware/x.yar", true)
	var names []string
	for _, r := range rs {
		names = append(names, r.Name)
	}
	if len(names) != 2 || names[0] != "First" || names[1] != "Second" {
		t.Fatalf("見出しを 2 つとも見つけられません: %v", names)
	}
}
