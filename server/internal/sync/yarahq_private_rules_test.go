package sync

import (
	"strings"
	"testing"
)

// `private rule` は他のルールの条件から参照される部品。以前の同期は見出しを
// `^\s*rule` でしか探さず、private rule を「ルールの始まり」と見なさなかった。
//
//   - ファイルの先頭にある private rule は、最初の rule より前なので**捨てられ**、
//   - rule の後ろにある private rule は、**直前のルールの本文に連結**されていた
//
// 公開ルール（Yara-Rules/rules の 7 ディレクトリ）には private rule が 35 本あり、
// 参照する側が 21 本ある（例: MALW_LinuxMoose.yar の moose は is_elf を参照）。
// 参照先が無いので、端末の走査器はこの 21 本を「未定義のルール参照」で読み込めない。
//
// 直し方: private rule は単独の行にせず、参照する側の本文の先頭に、参照している
// ものだけを（推移的に・ファイルの順で）載せる。端末は一式を 1 本の文字列に連結し、
// **先に定義されたルールしか参照できない**ので、行を分けると名前の並べ替えで
// 定義が後ろに回る。

const privateRulesYar = `/* 注記 */
private rule is_elf
{
    condition:
        uint32(0) == 0x464c457f
}

private rule unused_priv
{
    condition:
        filesize < 10
}

rule moose
{
    strings:
        $s1 = "cat /proc/cpuinfo"
    condition:
        is_elf and all of them
}

private rule helper_b : tagb
{
    strings:
        $b = "bbb"
    condition:
        $b
}

private rule helper_a
{
    condition:
        helper_b and is_elf
}

rule uses_chain
{
    condition:
        helper_a
}

rule standalone { condition: true }
`

func TestParseYARARulesInlinesReferencedPrivateRules(t *testing.T) {
	t.Setenv(inlinePrivateRulesEnv, "1")
	rs := parseYARARules([]byte(privateRulesYar), "malware/MALW_LinuxMoose.yar", true)
	byName := map[string]string{}
	for _, r := range rs {
		byName[r.Name] = r.Content
	}

	// private rule は単独の行にしない
	for _, n := range []string{"is_elf", "unused_priv", "helper_a", "helper_b"} {
		if _, ok := byName[n]; ok {
			t.Errorf("private rule %s を単独の行として取り込みました", n)
		}
	}
	if len(rs) != 3 {
		var names []string
		for _, r := range rs {
			names = append(names, r.Name)
		}
		t.Fatalf("行 = %v（moose・uses_chain・standalone の 3 本のはず）", names)
	}

	moose := byName["moose"]
	if !strings.Contains(moose, "private rule is_elf") {
		t.Errorf("moose に参照先の is_elf が載っていません:\n%s", moose)
	}
	if strings.Contains(moose, "unused_priv") || strings.Contains(moose, "helper_b") {
		t.Errorf("moose に参照していない private rule が載っています:\n%s", moose)
	}
	if strings.Index(moose, "private rule is_elf") > strings.Index(moose, "rule moose") {
		t.Errorf("参照先が後ろにあります（先に定義されていないと参照できない）:\n%s", moose)
	}

	// 推移的に、定義の順（ファイルの順）で載る
	chain := byName["uses_chain"]
	iElf := strings.Index(chain, "private rule is_elf")
	iB := strings.Index(chain, "private rule helper_b")
	iA := strings.Index(chain, "private rule helper_a")
	iU := strings.Index(chain, "rule uses_chain")
	if iElf < 0 || iB < 0 || iA < 0 || !(iElf < iB && iB < iA && iA < iU) {
		t.Errorf("uses_chain の参照先の並び: is_elf=%d helper_b=%d helper_a=%d 本体=%d\n%s", iElf, iB, iA, iU, chain)
	}

	// 参照しないルールは変わらない
	if strings.Contains(byName["standalone"], "private") {
		t.Errorf("standalone に private rule が載っています:\n%s", byName["standalone"])
	}
}

// 直前のルールの本文に、後ろの private rule が連結されないこと。
func TestParseYARARulesDoesNotGluePrivateRulesToThePreviousRule(t *testing.T) {
	rs := parseYARARules([]byte(privateRulesYar), "malware/x.yar", false)
	for _, r := range rs {
		if r.Name == "moose" && strings.Contains(r.Content, "helper_b") {
			t.Errorf("moose の本文に後ろの private rule が連結されています:\n%s", r.Content)
		}
	}
}

// 説明・重要度などは、そのルール自身の本文から取る（載せた参照先からではない）。
func TestParseYARARulesMetaComesFromTheRuleItself(t *testing.T) {
	src := "private rule p\n{\n meta:\n  description = \"部品の説明\"\n  severity = \"low\"\n condition: true\n}\n" +
		"rule r\n{\n meta:\n  description = \"本体の説明\"\n  severity = \"critical\"\n condition: p\n}\n"
	rs := parseYARARules([]byte(src), "malware/x.yar", false)
	if len(rs) != 1 {
		t.Fatalf("%d 本", len(rs))
	}
	if !strings.HasPrefix(rs[0].Description, "本体の説明") || rs[0].Severity != "critical" {
		t.Errorf("description=%q severity=%q", rs[0].Description, rs[0].Severity)
	}
}

// global rule は一式に連結すると全ルールに効いてしまうので取り込まない。
func TestParseYARARulesSkipsGlobalRules(t *testing.T) {
	src := "global rule g { condition: filesize < 100 }\nrule r { condition: true }\n"
	rs := parseYARARules([]byte(src), "malware/x.yar", true)
	if len(rs) != 1 || rs[0].Name != "r" || strings.Contains(rs[0].Content, "global") {
		t.Fatalf("rs = %+v", rs)
	}
}

// 同梱は設定で入れたときだけ（既定は切）。
//
// 配られている端末の走査器（#2265 より前）は private rule を読んでも印を残さず、
// 単独のルールとして一致を報告する。同梱した部品が正規のファイルに一致すると、
// 参照する側が一致しなくても部品の名前で鳴る。#2265 の走査器が端末に行き渡る
// までは、参照する側を本文だけで取り込む（以前の、先頭の private rule を捨てて
// いた挙動と同じ）。private rule を単独の行にしないこと・直前のルールに連結
// しないことは、設定によらない。
func TestParseYARARulesDoesNotInlinePrivateRulesByDefault(t *testing.T) {
	for _, v := range []string{"", "0", "false"} {
		t.Setenv(inlinePrivateRulesEnv, v)
		rs := parseYARARules([]byte(privateRulesYar), "malware/MALW_LinuxMoose.yar", true)
		if len(rs) != 3 {
			t.Fatalf("%s=%q: %d 本（moose・uses_chain・standalone の 3 本のはず）", inlinePrivateRulesEnv, v, len(rs))
		}
		for _, r := range rs {
			if strings.Contains(r.Content, "private rule") {
				t.Errorf("%s=%q: %s に private rule を載せました:\n%s", inlinePrivateRulesEnv, v, r.Name, r.Content)
			}
		}
	}
}
