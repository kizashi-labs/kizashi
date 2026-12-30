package rulebundle_test

import (
	"strings"
	"testing"

	"github.com/edr-platform/agent/internal/rulebundle"
	"github.com/edr-platform/agent/internal/scanner"
)

// 一式の 1 行が開いたままの `/*` で終わると、端末は一式を 1 本の文字列に
// 連結して読むので、**後ろの行が次の `*/` まで注記として黙って消える**。
//
// 実測 (2026-12-08、Yara-Rules/rules 0f935701 の 7 ディレクトリ): サーバの
// 切り出しが `/* … */` の中の `rule X {` でも行を切っていたため、本文が
// 開いた `/*` で終わる行が 28 本、余った `*/` を含む行が 29 本あった。
// 依存順に並べた一式で SharedStrings がこの形で消え、それを参照する
// LURK0・CCTV0 が「知らない識別子 SharedStrings」で未評価になっていた。
// SharedStrings は skipped にも名前で出ていなかった（消えたことが見えない）。

func loadBundle(t *testing.T, rules ...rulebundle.Rule) *scanner.YARAScanner {
	t.Helper()
	ys := scanner.NewYARAScanner()
	if err := rulebundle.AllRules(ys).ApplyBundle(&rulebundle.Bundle{YARA: rules}); err != nil {
		t.Fatalf("ApplyBundle: %v", err)
	}
	return ys
}

func skippedText(ys *scanner.YARAScanner) string {
	var sb strings.Builder
	for _, s := range ys.Skipped() {
		sb.WriteString(s.Name + ": " + s.Reason + "\n")
	}
	return sb.String()
}

// 行の中の開いた `/*` は、その行の中で止まる。後ろの行は読み込まれる。
func TestOpenBlockCommentDoesNotSwallowFollowingRules(t *testing.T) {
	ys := loadBundle(t,
		// 旧い切り出しが作った形: ルールの後ろに、注記で無効化されたルールの「/*」だけが残る
		rulebundle.Rule{Name: "Dangling", Content: "rule Dangling { condition: true }\n\n/*\n"},
		rulebundle.Rule{Name: "SharedStrings", Content: `rule SharedStrings : Family {
	strings:
		$i2 = /\\BT[0-9.]+\\ButterFlyDLL\\/
	condition:
		any of them
}`},
		rulebundle.Rule{Name: "LURK0", Content: "rule LURK0 { condition: SharedStrings }"},
		// 注記で無効化されたルールの残り半分（余った「*/」）
		rulebundle.Rule{Name: "Commented", Content: "rule Commented { condition: false }\n*/"},
	)
	sk := skippedText(ys)
	if strings.Contains(sk, "知らない識別子 SharedStrings") {
		t.Errorf("SharedStrings が前の行の開いた /* に飲み込まれています:\n%s", sk)
	}
	got := matched(ys, `\BT1.0\ButterFlyDLL\`)
	for _, want := range []string{"Dangling", "SharedStrings", "LURK0"} {
		if !got[want] {
			t.Errorf("%s が読み込まれていません（読み込み %d 本）。skipped:\n%s", want, ys.RuleCount(), sk)
		}
	}
	// 開いた /* は黙って閉じない。行の外の誤りとして数える。
	if !strings.Contains(sk, "閉じていない /* コメント") {
		t.Errorf("開いた /* が skipped に出ていません:\n%s", sk)
	}
	// どの行が開いたままだったかを名前で辿れること
	if !strings.Contains(sk, "直前のルール Dangling") {
		t.Errorf("開いた /* の skipped に直前のルール名がありません:\n%s", sk)
	}
}

// 末尾が `\\/` の正規表現（SharedStrings の $i2）は正しく閉じ、直後のルールも読める。
// 当初はこれが字句の読み違いを起こしていると疑ったが、単独では再現しなかった。
func TestRegexEndingInEscapedBackslashThenSlash(t *testing.T) {
	ys := loadBundle(t,
		rulebundle.Rule{Name: "R", Content: "rule R { strings: $a = /\\\\BT[0-9.]+\\\\ButterFlyDLL\\\\/ condition: $a }"},
		rulebundle.Rule{Name: "Next", Content: "rule Next { condition: R }"},
	)
	got := matched(ys, `\BT1.0\ButterFlyDLL\`)
	if !got["R"] || !got["Next"] {
		t.Fatalf("読み込み %d 本。skipped:\n%s", ys.RuleCount(), skippedText(ys))
	}
}

// matched は data に一致したルールの名前（読み込まれていないルールは一致しない）。
func matched(ys *scanner.YARAScanner, data string) map[string]bool {
	out := map[string]bool{}
	for _, m := range ys.ScanBytes([]byte(data)) {
		out[m.RuleName] = true
	}
	return out
}

// 閉じない hex の `{` も行の中で止まり、その行は名前つきで skipped に出る。
// 後ろの行は読み込まれる。
func TestUnclosedHexStaysInItsOwnRule(t *testing.T) {
	ys := loadBundle(t,
		rulebundle.Rule{Name: "BrokenHex", Content: "rule BrokenHex { strings: $a = { 4D 5A condition: $a"},
		rulebundle.Rule{Name: "After", Content: "rule After { condition: true }"},
		rulebundle.Rule{Name: "Closer", Content: "rule Closer { condition: true }"},
	)
	sk := skippedText(ys)
	got := matched(ys, "x")
	if !got["After"] || !got["Closer"] {
		t.Errorf("閉じない hex の後ろの行が読み込まれていません。skipped:\n%s", sk)
	}
	if !strings.Contains(sk, "BrokenHex: ") {
		t.Errorf("BrokenHex が名前つきで skipped に出ていません:\n%s", sk)
	}
}

// 境の文字列は、端末の rulebundle と走査器で同じであること（片方だけ変えると
// 境が注記として読み飛ばされ、行の区切りが効かなくなる）。
func TestRuleBoundaryMatchesScanner(t *testing.T) {
	if rulebundle.RuleBoundary != scanner.RuleBoundary {
		t.Fatalf("rulebundle.RuleBoundary %q と scanner.RuleBoundary %q が違います",
			rulebundle.RuleBoundary, scanner.RuleBoundary)
	}
}
