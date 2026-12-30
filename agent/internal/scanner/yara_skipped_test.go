package scanner

import (
	"strings"
	"testing"
)

// 評価できないルールは「一致」でも「黙って消える」でもなく、数えて名前と理由を残す。
func TestYARA_UnsupportedRulesAreSkippedAndReported(t *testing.T) {
	text := `import "pe"
rule ok_rule { strings: $a = "needle" condition: $a }
rule uses_module { strings: $a = "x" condition: math.entropy(0, filesize) > 7 and $a }
rule undefined_ref { strings: $a = "x" condition: is_elf and all of them }
rule for_loop { strings: $a = "x" condition: for any i in (1, 2, 3): (@a[i] < 10) }
rule xor_mod { strings: $a = "x" xor condition: $a }
rule bad_hex { strings: $h = { 4D ~5A } condition: $h }
rule only_wildcards { strings: $h = { ?? ?? } condition: $h }
rule too_many { strings: $a = "x" $b = "y" condition: 3 of them }
rule global_or_none { condition: any of them }
rule unknown_string { strings: $a = "x" condition: $b }
rule garbage_after { strings: $a = "x" condition: $a $a }
global rule g { condition: true }
rule ok_rule { condition: true }
rule last_ok : tag { condition: uint16(0) == 0x5a4d }
`
	s := NewYARAScanner()
	if err := s.LoadRules(text); err != nil {
		t.Fatalf("LoadRules: %v", err)
	}
	if got := s.RuleCount(); got != 2 {
		t.Errorf("RuleCount = %d, want 2 (ok_rule, last_ok)", got)
	}
	want := map[string]string{
		"uses_module":    "モジュール",
		"undefined_ref":  "is_elf",
		"for_loop":       "..",
		"xor_mod":        "xor",
		"bad_hex":        "~",
		"only_wildcards": "固定のバイト",
		"too_many":       "3 of",
		"global_or_none": "1 本もありません",
		"unknown_string": "$b",
		"garbage_after":  "後ろに",
		"g":              "global",
		"ok_rule":        "同じ名前",
	}
	got := map[string]string{}
	for _, sk := range s.Skipped() {
		got[sk.Name] = sk.Reason
	}
	for name, frag := range want {
		reason, ok := got[name]
		if !ok {
			t.Errorf("%s が Skipped() にありません（%v）", name, got)
			continue
		}
		if !strings.Contains(reason, frag) {
			t.Errorf("%s の理由 %q に %q が含まれていません", name, reason, frag)
		}
	}
	if len(s.Skipped()) != len(want) {
		t.Errorf("Skipped() = %d 件, want %d: %v", len(s.Skipped()), len(want), got)
	}
	// 読み込まなかったルールは何にも一致しない。
	for _, m := range s.ScanBytes([]byte("MZ needle x y")) {
		if m.RuleName != "ok_rule" && m.RuleName != "last_ok" {
			t.Errorf("読み込まなかったはずの %s が一致しました", m.RuleName)
		}
	}
}

// ReplaceRules は読み込まなかった記録も入れ替える。
func TestYARA_ReplaceRulesResetsSkipped(t *testing.T) {
	s := NewYARAScanner()
	_ = s.LoadRules(`rule bad { condition: is_elf }`)
	if len(s.Skipped()) != 1 {
		t.Fatalf("Skipped = %v", s.Skipped())
	}
	_ = s.ReplaceRules(`rule good { condition: true }`)
	if len(s.Skipped()) != 0 || s.RuleCount() != 1 {
		t.Errorf("after replace: skipped=%v count=%d", s.Skipped(), s.RuleCount())
	}
}

// 1 本の字句の誤り（閉じていない文字列）で、後ろのルールまで読めなくしない。
func TestYARA_LexErrorDoesNotSwallowFollowingRules(t *testing.T) {
	s := NewYARAScanner()
	_ = s.LoadRules(`rule broken { strings: $a = "unterminated
condition: $a }
rule after { strings: $a = "fine" condition: $a }`)
	if len(s.ScanBytes([]byte("fine"))) != 1 {
		t.Errorf("後ろのルールが一致しません。skipped=%v count=%d", s.Skipped(), s.RuleCount())
	}
	if len(s.Skipped()) != 1 || s.Skipped()[0].Name != "broken" {
		t.Errorf("Skipped = %v, want [broken]", s.Skipped())
	}
}

// 1 行に詰めた書き方（memrules.go の組み込みルールの形）も読めること。
func TestYARA_SingleLineSections(t *testing.T) {
	s := NewYARAScanner()
	_ = s.LoadRules(`rule InMemory_Test_Implant {
    meta: description = "test marker"
    strings:
        $s = "in_memory_implant_test"
    condition: any of them
}`)
	if s.RuleCount() != 1 || len(s.Skipped()) != 0 {
		t.Fatalf("count=%d skipped=%v", s.RuleCount(), s.Skipped())
	}
	if len(s.ScanBytes([]byte("xx in_memory_implant_test xx"))) != 1 {
		t.Error("一致しません")
	}
	if len(s.ScanBytes([]byte("nothing"))) != 0 {
		t.Error("無関係な中身に一致しました")
	}
}

// 条件の評価（未定は一致に数えない）。
func TestYARA_ConditionEvaluation(t *testing.T) {
	data := []byte("MZ\x90\x00abcabcabc")
	tests := []struct {
		cond string
		want bool
	}{
		{"uint16(0) == 0x5a4d", true},
		{"uint16be(0) == 0x4d5a", true},
		{"uint8(2) == 0x90 and int8(2) == -112", true},
		{"uint32(1000) == 0", false},       // 未定
		{"not (uint32(1000) == 0)", false}, // not 未定 は未定
		{"uint32(1000) == 0 or $a", true},  // or の片側が真
		{"#a == 3 and @a[2] == 7", true},   // 個数と位置
		{"@a[9] == 0", false},              // 無い一致の位置は未定
		{"$a at 4 and not $a at 5", true},  //
		{"$a in (5..9) and not $b", true},  //
		{"filesize == 13 and filesize < 1KB", true},
		{"(filesize \\ 0) == 1", false}, // 0 で割ると未定
		{"2 of ($a, $b, $c*)", true},    // $a と $c1
		{"50% of them", true},           // 2/3
		{"all of ($c*)", true},          //
		{"none of ($b)", true},          //
		{"1 + 2 * 3 == 7 and (1 << 4) == 16", true},
	}
	for _, tc := range tests {
		t.Run(tc.cond, func(t *testing.T) {
			s := NewYARAScanner()
			_ = s.LoadRules(`rule r { strings: $a = "abc" $b = "zzz" $c1 = "bca" condition: ` + tc.cond + ` }`)
			if sk := s.Skipped(); len(sk) != 0 {
				t.Fatalf("読み込まれませんでした: %v", sk)
			}
			if got := len(s.ScanBytes(data)) == 1; got != tc.want {
				t.Errorf("match = %v, want %v", got, tc.want)
			}
		})
	}
}

// hex のジャンプと半バイトのワイルドカード。
func TestYARA_HexJumps(t *testing.T) {
	s := NewYARAScanner()
	_ = s.LoadRules(`rule j { strings: $h = { 4D 5A [2-4] 5? 45 } condition: $h }`)
	if sk := s.Skipped(); len(sk) != 0 {
		t.Fatalf("skipped: %v", sk)
	}
	cases := map[string]bool{
		"MZ..PE":    true,
		"MZ....PE":  true,
		"MZ.....PE": false, // ジャンプ 5 は範囲外
		"MZ.PE":     false,
		"MZ..QE":    true, // 0x51 は 5?
		"MZ..`E":    false,
	}
	for in, want := range cases {
		if got := len(s.ScanBytes([]byte(in))) == 1; got != want {
			t.Errorf("%q: match = %v, want %v", in, got, want)
		}
	}
}
