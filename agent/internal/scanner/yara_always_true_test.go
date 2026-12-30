package scanner

import (
	"encoding/binary"
	"strings"
	"testing"
)

// 2026-12-06 23:47Z、RHEL の検証端末（agent 1.4.56、署名済みバンドル 1,230 本）で
// 手動スキャンをしたところ、188 ファイルの全部に同じ 18 本が一致した。18 バイトの
// .bash_logout にも一致していた。
//
// 下のルールは、そのとき一致した本のうち 12 本の**条件の形**をそのまま写したもの
// （本文は検証 EC2 の yara_rules 表から読んだ。文字列の中身は短くしてある）。
// どの形も「中身の無いファイルに一致する」ことは無い。
//
// 走査器が落としていた構文は 2 つあった:
//
//	A. 「<前置き> and N of them」を「N of them」と読み、N の読み取りに失敗して
//	   n=0、つまり「0 本以上が一致」＝常に真にしていた（11 本）
//	B. 読めない hex 文字列（交替 `( A | B )`）を黙って捨て、「all of them」を
//	   「0 本中 0 本が一致」＝常に真にしていた（remsec_executable_blob_parser）
var alwaysTrueShapes = []struct {
	name string
	rule string
}{
	{"filesize and 1 of them", `rule IronPanda_Webshell_JSP
{
    strings:
        $s1 = "Bin_ExecSql("
        $s2 = "ShowDatabase("
    condition:
        filesize < 330KB and 1 of them
}`},
	{"header at 0 and all of them", `rule FE_LEGALSTRIKE_RTF {
    strings:
        $header = "{\\rt"
        $lnkinfo = "4c0069006e006b0049006e0066006f"
    condition:
        $header at 0 and all of them
}`},
	{"name with colon, MZ at 0 and all of them, escaped quote", `rule sakula_v1_1: RAT
{
    strings:
        $m1 = "%d_of_%d_for_%s_on_%s"
        $m2 = "/c ping 127.0.0.1 & del /q \"%s\""
        $MZ = "MZ"
    condition:
        $MZ at 0 and all of them
}`},
	{"hex alternation with all of them", `rule remsec_executable_blob_parser
 {
     strings:
         $code ={ ( 0F 82 ?? ?? 00 00 | 72 ?? ) ( 81 | 41 81 ) ( 3? | 3C 24 | 7D 00 ) 02 AA 02 C1 }
     condition:
         all of them
 }`},
	{"x1 or 2 of them", `rule APT_Project_Sauron_basex_module
{
    strings:
        $x1 = "64, 64url, 32, 32url or 16."
        $s2 = "Force decoding when input is invalid/corrupt"
        $s3 = "This cruft"
    condition:
        $x1 or 2 of them
}`},
	{"PE header and all of them", `rule HKTL_NET_NAME_cve_2017_7269_tool {
    strings:
        $name = "cve-2017-7269-tool" ascii wide
        $compile = "AssemblyTitle" ascii wide
    condition:
        (uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550) and all of them
}`},
	{"PE header and any of them", `rule HKTL_NET_GUID_CVE_2019_1064 {
    strings:
        $typelibguid0 = "ff97e98a-635e-4ea9-b2d0-1a13f6bdbc38" ascii nocase wide
    condition:
        (uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550) and any of them
}`},
	{"MZ and filesize and all of them", `rule CVE_2015_1674_CNGSYS {
	strings:
		$s1 = "\\Device\\CNG" fullword wide
		$s2 = "GetProcAddress" fullword ascii
	condition:
		uint16(0) == 0x5a4d and filesize < 60KB and all of them
}`},
	{"undefined rule reference and all of them", `rule moose
{
    strings:
        $s0 = "Status: OK"
        $s1 = "--scrypt"
    condition:
        is_elf and all of them
}`},
	{"tag with colon, MZ and filesize and all of them", `rule Exploit_MS15_077_078_HackingTeam: Exploit {
	strings:
		$s1 = "\\SystemRoot\\system32\\CI.dll" fullword ascii /* PEStudio Blacklist: strings */
		$s4 = "CRTDLL.DLL" fullword ascii
	condition:
		uint16(0) == 0x5a4d and filesize < 2500KB and all of them
}`},
	{"SWF magic and 1 of them", `rule Flash_CVE_2015_5119_APT3 : Exploit {
    strings:
        $s0 = "HT_exploit" fullword ascii
        $s2 = "flash_exploit_" ascii
    condition:
        uint16(0) == 0x5746 and 1 of them
}`},
}

// 端末で全ルールに一致された実物と同じ大きさ・同じ種類の中身。
var benignFiles = map[string][]byte{
	".bash_logout (18 bytes)": []byte("# ~/.bash_logout\n\n"),
	"empty":                   {},
	"shell script":            []byte("#!/bin/sh\necho hello\nexit 0\n"),
}

func TestYARA_ConditionShapesDoNotMatchBenignFiles(t *testing.T) {
	for _, tc := range alwaysTrueShapes {
		t.Run(tc.name, func(t *testing.T) {
			s := NewYARAScanner()
			if err := s.LoadRules(tc.rule); err != nil {
				t.Fatalf("LoadRules: %v", err)
			}
			for fname, data := range benignFiles {
				if got := s.ScanBytes(data); len(got) != 0 {
					t.Errorf("%s に一致しました（%s）。条件が常に真になっています", fname, got[0].RuleName)
				}
			}
		})
	}
}

// 全部を 1 つの文字列で積んでも（バンドルはこの形）、同じであること。
func TestYARA_BundleOfShapesMatchesNothingBenign(t *testing.T) {
	var all []string
	for _, tc := range alwaysTrueShapes {
		all = append(all, tc.rule)
	}
	s := NewYARAScanner()
	if err := s.LoadRules(strings.Join(all, "\n\n")); err != nil {
		t.Fatalf("LoadRules: %v", err)
	}
	if got := s.ScanBytes(benignFiles[".bash_logout (18 bytes)"]); len(got) != 0 {
		var names []string
		for _, m := range got {
			names = append(names, m.RuleName)
		}
		t.Errorf(".bash_logout に %d 本が一致しました: %v", len(got), names)
	}
}

// ルール名に「:」が付いて報告されていた（`sakula_v1_1:`）。
func TestYARA_RuleNameStopsAtColon(t *testing.T) {
	for _, header := range []string{
		"rule sakula_v1_1: RAT\n{",
		"rule sakula_v1_1 : RAT {",
		"rule sakula_v1_1:RAT{",
	} {
		s := NewYARAScanner()
		rule := header + `
    strings:
        $a = "needle"
    condition:
        $a
}`
		if err := s.LoadRules(rule); err != nil {
			t.Fatalf("LoadRules(%q): %v", header, err)
		}
		got := s.ScanBytes([]byte("a needle here"))
		if len(got) != 1 {
			t.Fatalf("%q: matches = %d, want 1", header, len(got))
		}
		if got[0].RuleName != "sakula_v1_1" {
			t.Errorf("%q: RuleName = %q, want sakula_v1_1", header, got[0].RuleName)
		}
		if len(got[0].Tags) != 1 || got[0].Tags[0] != "RAT" {
			t.Errorf("%q: Tags = %v, want [RAT]", header, got[0].Tags)
		}
	}
}

// 直したあとも、条件が本当に満たされるファイルには一致すること
// （全部を「読み込まない」に倒して緑にしたのではないことの確認）。
func minimalPE(extra ...string) []byte {
	buf := make([]byte, 0x200)
	copy(buf, "MZ")
	binary.LittleEndian.PutUint32(buf[0x3C:], 0x80)
	copy(buf[0x80:], "PE\x00\x00")
	for _, e := range extra {
		buf = append(buf, e...)
		buf = append(buf, 0)
	}
	return buf
}

func wide(s string) string {
	return string(toUTF16LE([]byte(s)))
}

func TestYARA_ConditionShapesStillMatchRealPositives(t *testing.T) {
	tests := []struct {
		name string
		rule string
		data []byte
		want bool
	}{
		{"PE header and all of them / PE with both strings",
			alwaysTrueShapes[5].rule,
			minimalPE(wide("cve-2017-7269-tool"), "AssemblyTitle"), true},
		{"PE header and all of them / PE missing one string",
			alwaysTrueShapes[5].rule,
			minimalPE("cve-2017-7269-tool"), false},
		{"PE header and all of them / strings but not a PE",
			alwaysTrueShapes[5].rule,
			[]byte("cve-2017-7269-tool AssemblyTitle"), false},
		{"PE header and any of them / nocase wide",
			alwaysTrueShapes[6].rule,
			minimalPE(wide("FF97E98A-635E-4EA9-B2D0-1A13F6BDBC38")), true},
		{"MZ at 0 and all of them / escaped quote string",
			alwaysTrueShapes[2].rule,
			[]byte("MZ..%d_of_%d_for_%s_on_%s../c ping 127.0.0.1 & del /q \"%s\""), true},
		{"MZ at 0 and all of them / MZ not at 0",
			alwaysTrueShapes[2].rule,
			[]byte("xMZ..%d_of_%d_for_%s_on_%s../c ping 127.0.0.1 & del /q \"%s\""), false},
		{"filesize and 1 of them / small file with string",
			alwaysTrueShapes[0].rule,
			[]byte("<% Bin_ExecSql(x) %>"), true},
		{"x1 or 2 of them / x1 alone",
			alwaysTrueShapes[4].rule,
			[]byte("use 64, 64url, 32, 32url or 16."), true},
		{"x1 or 2 of them / two of the others",
			alwaysTrueShapes[4].rule,
			[]byte("Force decoding when input is invalid/corrupt; This cruft"), true},
		{"x1 or 2 of them / only one of the others",
			alwaysTrueShapes[4].rule,
			[]byte("This cruft"), false},
		{"hex alternation / matching bytes",
			alwaysTrueShapes[3].rule,
			[]byte{0x00, 0x72, 0x10, 0x41, 0x81, 0x3C, 0x24, 0x02, 0xAA, 0x02, 0xC1, 0x00}, true},
		{"hex alternation / nibble wildcard 3?",
			alwaysTrueShapes[3].rule,
			[]byte{0x0F, 0x82, 0x01, 0x02, 0x00, 0x00, 0x81, 0x37, 0x02, 0xAA, 0x02, 0xC1}, true},
		{"hex alternation / last byte differs",
			alwaysTrueShapes[3].rule,
			[]byte{0x72, 0x10, 0x81, 0x37, 0x02, 0xAA, 0x02, 0xC2}, false},
		{"fullword / embedded in a longer word",
			alwaysTrueShapes[10].rule,
			[]byte("FWS....xHT_exploitx"), false},
		{"fullword / delimited",
			alwaysTrueShapes[10].rule,
			[]byte("FWS.... HT_exploit "), true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := NewYARAScanner()
			if err := s.LoadRules(tc.rule); err != nil {
				t.Fatalf("LoadRules: %v", err)
			}
			got := len(s.ScanBytes(tc.data)) > 0
			if got != tc.want {
				t.Errorf("match = %v, want %v", got, tc.want)
			}
		})
	}
}

// 「wide」だけの文字列は ASCII では一致しない（YARA の意味。`ascii` が要る）。
func TestYARA_WideOnlyDoesNotMatchASCII(t *testing.T) {
	s := NewYARAScanner()
	if err := s.LoadRules(`rule W { strings: $a = "\\Device\\CNG" wide condition: $a }`); err != nil {
		t.Fatal(err)
	}
	if len(s.ScanBytes([]byte(`\Device\CNG`))) != 0 {
		t.Error("wide だけの文字列が ASCII に一致しました")
	}
	if len(s.ScanBytes([]byte(wide(`\Device\CNG`)))) != 1 {
		t.Error("wide だけの文字列が UTF-16LE に一致しません")
	}
}

// private rule は参照できるが、一致としては報告しない。
func TestYARA_PrivateRuleReference(t *testing.T) {
	s := NewYARAScanner()
	if err := s.LoadRules(`private rule is_elf { condition: uint32(0) == 0x464c457f }
rule moose {
    strings:
        $s0 = "Status: OK"
    condition:
        is_elf and all of them
}`); err != nil {
		t.Fatal(err)
	}
	if got := s.ScanBytes([]byte("\x7fELF....Status: OK")); len(got) != 1 || got[0].RuleName != "moose" {
		t.Errorf("ELF with string: got %v, want [moose]", got)
	}
	if got := s.ScanBytes([]byte("Status: OK")); len(got) != 0 {
		t.Errorf("not an ELF: got %d matches, want 0", len(got))
	}
}
