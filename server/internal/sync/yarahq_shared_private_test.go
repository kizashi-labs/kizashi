package sync

import (
	"github.com/edr-platform/server/internal/store"
	"strings"
	"testing"
)

// ファイルをまたぐ private rule の参照。
//
// Yara-Rules/rules は複数のファイルで使う部品を malware/000_common_rules.yar に
// まとめている（`private rule is__elf`）。本家はインデックスの include でこの
// ファイルを先に読ませるが、同期はファイルを 1 本ずつ切り出すので、参照する側
// （Mirai_Okiru・TinyShell など約 10 本）の行に is__elf が無く、端末では
// 「未定義のルール参照」で読み込まれず未評価になっていた。

const commonRulesYar = `/* Rules that are included in several other files. */
private rule is__elf {
	strings:
		$header = { 7F 45 4C 46 }
	condition:
		$header at 0
}

private rule is__elf_helper {
	condition:
		filesize > 4
}

private rule is__elf_chain {
	condition:
		is__elf and is__elf_helper
}

rule is__Mirai_gen7 { condition: true }
`

const miraiYar = `private rule local_part { condition: filesize < 100000 }

rule Mirai_Okiru {
	strings:
		$s = "okiru"
	condition:
		is__elf and local_part and $s
}

rule Uses_Chain { condition: is__elf_chain }
`

func byRuleName(rs [][]store.UpsertYARARuleInput) map[string]string {
	out := map[string]string{}
	for _, f := range rs {
		for _, r := range f {
			out[r.Name] = r.Content
		}
	}
	return out
}

func TestParseYARAFilesInlinesPrivateRulesFromOtherFiles(t *testing.T) {
	t.Setenv(inlinePrivateRulesEnv, "1")
	got := byRuleName(parseYARAFiles([]yaraFile{
		{path: "malware/MALW_Mirai_Okiru_ELF.yar", content: []byte(miraiYar)},
		{path: "malware/000_common_rules.yar", content: []byte(commonRulesYar)},
	}, true))

	okiru := got["Mirai_Okiru"]
	iElf := strings.Index(okiru, "private rule is__elf {")
	iLocal := strings.Index(okiru, "private rule local_part")
	iBody := strings.Index(okiru, "rule Mirai_Okiru")
	if iElf < 0 {
		t.Fatalf("別ファイルの is__elf が載っていない。**端末では未定義の参照で未評価になる**\n%s", okiru)
	}
	if iLocal < 0 || !(iElf < iBody && iLocal < iBody) {
		t.Errorf("参照先が本体より先に来ていない: is__elf=%d local_part=%d 本体=%d\n%s", iElf, iLocal, iBody, okiru)
	}
	if strings.Contains(okiru, "is__elf_helper") || strings.Contains(okiru, "is__Mirai_gen7") {
		t.Errorf("参照していないルールが載っている:\n%s", okiru)
	}

	// 別ファイルの部品が、そのファイルの中の部品を参照していても推移的に載る。
	chain := got["Uses_Chain"]
	iE := strings.Index(chain, "private rule is__elf {")
	iH := strings.Index(chain, "private rule is__elf_helper")
	iC := strings.Index(chain, "private rule is__elf_chain")
	iU := strings.Index(chain, "rule Uses_Chain")
	if iE < 0 || iH < 0 || iC < 0 || !(iE < iC && iH < iC && iC < iU) {
		t.Errorf("推移的な参照の並び: is__elf=%d helper=%d chain=%d 本体=%d\n%s", iE, iH, iC, iU, chain)
	}
}

// 同じ名前の private rule が別々のファイルに**違う本文で**あるときは、どれが
// 意図した部品か分からないので載せない（取り違えると誤った条件で鳴る）。
// 同じファイルの定義は、別ファイルの定義より優先する。
func TestParseYARAFilesDoesNotGuessBetweenDifferentDefinitions(t *testing.T) {
	t.Setenv(inlinePrivateRulesEnv, "1")
	a := `private rule part { condition: filesize < 10 }`
	b := `private rule part { condition: filesize > 10 }`
	user := `rule user { condition: part }`
	own := `private rule part { condition: true }

rule own { condition: part }`
	got := byRuleName(parseYARAFiles([]yaraFile{
		{path: "malware/a.yar", content: []byte(a)},
		{path: "malware/b.yar", content: []byte(b)},
		{path: "malware/user.yar", content: []byte(user)},
		{path: "malware/own.yar", content: []byte(own)},
	}, true))
	if strings.Contains(got["user"], "private rule part") {
		t.Errorf("本文の違う 2 つの定義のどちらかを当て推量で載せた:\n%s", got["user"])
	}
	if !strings.Contains(got["own"], "condition: true }") || strings.Contains(got["own"], "filesize") {
		t.Errorf("同じファイルの定義を優先していない:\n%s", got["own"])
	}

	// 同じ本文なら、どのファイルの定義でも同じなので載せる。
	got = byRuleName(parseYARAFiles([]yaraFile{
		{path: "malware/a.yar", content: []byte(a)},
		{path: "malware/a2.yar", content: []byte(a)},
		{path: "malware/user.yar", content: []byte(user)},
	}, true))
	if !strings.Contains(got["user"], "private rule part") {
		t.Errorf("同じ本文の定義なのに載せていない:\n%s", got["user"])
	}
}

// 既定（同梱が切）では、別ファイルの部品も載せない（#2284 と同じ理由）。
func TestParseYARAFilesDoesNotInlineAcrossFilesByDefault(t *testing.T) {
	t.Setenv(inlinePrivateRulesEnv, "")
	got := byRuleName(parseYARAFiles([]yaraFile{
		{path: "malware/MALW_Mirai_Okiru_ELF.yar", content: []byte(miraiYar)},
		{path: "malware/000_common_rules.yar", content: []byte(commonRulesYar)},
	}, true))
	if strings.Contains(got["Mirai_Okiru"], "private rule") {
		t.Errorf("既定で private rule を載せた:\n%s", got["Mirai_Okiru"])
	}
}

// 直接参照している部品同士にも依存があるとき、依存の順に載ること。
//
// ルールが A と B を直接参照し、A が B も参照する。A を辿る前に B を
// 「済み」にすると、A の中で B を飛ばして A, B の順に載り、端末は A を
// 「未定義のルール参照」で読めず、本体も読めない（Codex の指摘で再現）。
func TestParseYARAFilesOrdersSiblingDependencies(t *testing.T) {
	t.Setenv(inlinePrivateRulesEnv, "1")
	got := byRuleName(parseYARAFiles([]yaraFile{
		{path: "malware/a.yar", content: []byte(`private rule A { condition: B }`)},
		{path: "malware/b.yar", content: []byte(`private rule B { condition: true }`)},
		{path: "malware/user.yar", content: []byte(`rule user { condition: A and B }`)},
	}, true))
	u := got["user"]
	iA := strings.Index(u, "private rule A")
	iB := strings.Index(u, "private rule B")
	iU := strings.Index(u, "rule user")
	if iA < 0 || iB < 0 || !(iB < iA && iA < iU) {
		t.Errorf("依存の順に載っていない: B=%d A=%d 本体=%d\n%s", iB, iA, iU, u)
	}
	if strings.Count(u, "private rule B") != 1 {
		t.Errorf("B が重複して載っている:\n%s", u)
	}
}
