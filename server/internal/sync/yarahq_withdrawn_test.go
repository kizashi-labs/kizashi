package sync

import (
	"reflect"
	"testing"

	"github.com/edr-platform/server/internal/rulebundle"
)

// 作者が注記にして取り下げたルールは、取り込み済みの行を無効にする対象になる。
//
// 実測（2026-12-09、公開中の一式 4b092f95）: maldocs/maldoc_somerules.yar の
// maldoc_suspicious_strings（「Commented because of High FP rate」）と
// malware/APT_APT1.yar の APT1_payloads が、以前の取り込みの誤りで行として入り、
// 有効のまま正規の DLL の大半に一致していた。
func TestCommentedOutRuleNames(t *testing.T) {
	files := []yaraFile{
		{path: "maldocs/maldoc_somerules.yar", content: []byte(
			"rule Live1 { condition: true }\n" +
				"// 20150909 - Issue #39 - Commented because of High FP rate\n" +
				"/*\nrule maldoc_suspicious_strings : maldoc\n{\n strings: $a = \"LoadLibrary\"\n condition: any of them\n}\n*/\n" +
				// 行頭が `//` の見出しは見出しの形に当たらない（数えない。切り出しも同じ）
				"// rule LineCommented { condition: true }\n")},
		{path: "malware/APT_APT1.yar", content: []byte(
			"/*\nrule APT1_payloads\n{\n condition: true\n}\n*/\n" +
				// 別のファイルで生きている同名のルールは巻き込まない
				"/*\nrule Live1 { condition: false }\n*/\n")},
		{path: "malware/other.yar", content: []byte(
			// 文字列の中の見出しは取り下げではない（そもそも見出しの形でも行頭でもない）
			"rule Str { strings: $a = \"rule Fake { }\" condition: $a }\n")},
	}
	got := commentedOutRuleNames(files)
	want := []string{"APT1_payloads", "maldoc_suspicious_strings"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("commentedOutRuleNames = %v, want %v", got, want)
	}
}

// antidebug_antivm の印の無いルール（anti_dbg・Check_VmTools …）にも情報用の印が付き、
// autoEnable でも有効にならない。他の場所のルールには付かない。
func TestParseYARARulesTagsInformationalPath(t *testing.T) {
	src := "rule anti_dbg\n{\n strings: $a = \"IsDebuggerPresent\"\n condition: $a\n}\n" +
		"rule DebuggerPattern__RDTSC : AntiDebug DebuggerPattern\n{\n strings: $1 = { 0F 31 }\n condition: any of them\n}\n"
	for _, auto := range []bool{false, true} {
		rs := parseYARARules([]byte(src), "antidebug_antivm/antidebug_antivm.yar", auto)
		if len(rs) != 2 {
			t.Fatalf("rules = %d", len(rs))
		}
		for _, r := range rs {
			if r.Enabled {
				t.Errorf("autoEnable=%v: 情報用の %s を有効にしました", auto, r.Name)
			}
			if !hasTagFold(r.Tags, rulebundle.InformationalTag) {
				t.Errorf("%s に %q の印がありません（tags=%v）", r.Name, rulebundle.InformationalTag, r.Tags)
			}
			if !rulebundle.Informational(rulebundle.Rule{Name: r.Name, Content: r.Content, Tags: r.Tags}) {
				t.Errorf("%s が publish で外れません", r.Name)
			}
		}
	}
	for _, r := range parseYARARules([]byte(src), "malware/x.yar", true) {
		if hasTagFold(r.Tags, rulebundle.InformationalTag) {
			t.Errorf("malware/ の %s に情報用の印を付けました", r.Name)
		}
	}
}

// 誤検知が多いと実測で分かった公開ルールには、取り込み元の場所と名前の組で印を付ける。
// 同じ名前でも別の場所のルールには付けない。
func TestParseYARARulesTagsNoisyImports(t *testing.T) {
	src := "rule powershell {\nstrings:\n$a = \"powershell\" nocase\ncondition:\n$a\n}\n"
	rs := parseYARARules([]byte(src), "maldocs/Maldoc_PowerPointMouse.yar", true)
	if len(rs) != 1 || !hasTagFold(rs[0].Tags, rulebundle.NoisyTag) || rs[0].Enabled {
		t.Fatalf("powershell: tags=%v enabled=%v（noisy の印が付き、有効にならないこと）", rs[0].Tags, rs[0].Enabled)
	}
	if !rulebundle.Undistributed(rulebundle.Rule{Name: rs[0].Name, Content: rs[0].Content, Tags: rs[0].Tags}) {
		t.Fatal("noisy の印のルールが配布から外れません")
	}
	other := parseYARARules([]byte(src), "malware/other.yar", true)
	if hasTagFold(other[0].Tags, rulebundle.NoisyTag) {
		t.Fatal("別の場所の同名のルールに noisy を付けました")
	}
}
