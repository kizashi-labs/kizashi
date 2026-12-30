package scanner

import (
	"strings"
	"testing"
)

// 同じ名前・同じ本文の再定義は、読み込まずに数えもしない（無かったことにする）。
//
// サーバの同期（PR #2284）は private rule を、参照する側の各ルールの本文の先頭に
// 載せる。同じ private rule を複数のルールが参照すると、一式（名前で並べて 1 本に
// 連結したもの）の中に同じ定義が何度も現れる（公開ルールで 35 本が 61 部）。
// 2 つ目以降を「同じ名前のルールが既にあります」で数えると、端末の「未評価 N本」が
// 中身の同じ重複の分だけ増え、本当に評価できないルールと区別できなくなる。
const dupPrivate = `private rule is_elf
{
    condition:
        uint32(0) == 0x464c457f
}`

func TestYARA_IdenticalRedefinitionIsNotCounted(t *testing.T) {
	text := dupPrivate + "\n\nrule a { strings: $s = \"aaa\" condition: is_elf and $s }\n\n" +
		dupPrivate + "\n\nrule b { strings: $s = \"bbb\" condition: is_elf and $s }"
	s := NewYARAScanner()
	_ = s.LoadRules(text)
	if sk := s.Skipped(); len(sk) != 0 {
		t.Fatalf("同じ本文の再定義を数えました: %v", sk)
	}
	if s.RuleCount() != 3 { // is_elf（1 つだけ）・a・b
		t.Fatalf("RuleCount = %d, want 3", s.RuleCount())
	}
	elf := []byte("\x7fELF--aaa--bbb")
	got := s.ScanBytes(elf)
	names := map[string]bool{}
	for _, m := range got {
		names[m.RuleName] = true
	}
	if !names["a"] || !names["b"] || names["is_elf"] || len(got) != 2 {
		t.Errorf("一致 = %v（a と b だけのはず。private は報告しない）", got)
	}
}

// 空白や改行の違いは同じ本文として扱う（字句で比べる）。
func TestYARA_IdenticalRedefinitionIgnoresWhitespace(t *testing.T) {
	text := dupPrivate + "\n\nprivate rule is_elf { condition: uint32(0) == 0x464c457f }\nrule a { condition: is_elf }"
	s := NewYARAScanner()
	_ = s.LoadRules(text)
	if sk := s.Skipped(); len(sk) != 0 {
		t.Fatalf("Skipped = %v", sk)
	}
}

// LoadRules を分けて呼んでも同じ（先の呼び出しで読み込んだ定義と比べる）。
func TestYARA_IdenticalRedefinitionAcrossLoadRules(t *testing.T) {
	s := NewYARAScanner()
	_ = s.LoadRules(dupPrivate + "\nrule a { condition: is_elf }")
	_ = s.LoadRules(dupPrivate + "\nrule b { condition: is_elf }")
	if sk := s.Skipped(); len(sk) != 0 {
		t.Fatalf("Skipped = %v", sk)
	}
	if s.RuleCount() != 3 {
		t.Fatalf("RuleCount = %d, want 3", s.RuleCount())
	}
}

// 本文が違う同名の定義は、これまでどおり読み込まずに数える（先の定義が残る）。
func TestYARA_DifferentRedefinitionIsStillSkipped(t *testing.T) {
	text := dupPrivate + "\n\nprivate rule is_elf { condition: uint16(0) == 0x5a4d }\nrule a { condition: is_elf }"
	s := NewYARAScanner()
	_ = s.LoadRules(text)
	sk := s.Skipped()
	if len(sk) != 1 || sk[0].Name != "is_elf" || !strings.Contains(sk[0].Reason, "同じ名前") {
		t.Fatalf("Skipped = %v", sk)
	}
	if got := s.ScanBytes([]byte("\x7fELF")); len(got) != 1 {
		t.Errorf("先の定義（ELF）で一致するはず: %v", got)
	}
}

// 読み込めなかった定義が同じ本文でもう一度来ても、1 本として数える。
func TestYARA_IdenticalRedefinitionOfASkippedRuleCountsOnce(t *testing.T) {
	bad := "private rule p { condition: math.entropy(0, filesize) > 7 }"
	s := NewYARAScanner()
	_ = s.LoadRules(bad + "\n" + bad + "\nrule a { condition: true }")
	sk := s.Skipped()
	if len(sk) != 1 || sk[0].Name != "p" {
		t.Fatalf("Skipped = %v（p を 1 本だけ数えるはず）", sk)
	}
}
