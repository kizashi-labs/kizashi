package scanner

import (
	"encoding/binary"
	"strings"
	"testing"
)

// buildTestPE はセクション 2 つ（.text / .rdata）、入口、取り込み 1 つ、
// 書き出し 1 つを持つ最小の PE32 を組む。
//
//	.text   VA 0x1000  file 0x400  入口 RVA 0x1010 → file 0x410
//	.rdata  VA 0x2000  file 0x800  取り込み表・書き出し表
func buildTestPE() []byte {
	b := make([]byte, 0xC00)
	le16 := func(off int, v uint16) { binary.LittleEndian.PutUint16(b[off:], v) }
	le32 := func(off int, v uint32) { binary.LittleEndian.PutUint32(b[off:], v) }
	copy(b, "MZ")
	le32(0x3C, 0x40)
	copy(b[0x40:], "PE\x00\x00")
	fh := 0x44
	le16(fh, 0x14c)        // machine i386
	le16(fh+2, 2)          // sections
	le32(fh+4, 0x5F000000) // timestamp
	le16(fh+16, 0xE0)      // optional header size
	le16(fh+18, 0x0102)    // EXECUTABLE_IMAGE | MACHINE_32BIT
	opt := fh + 20
	le16(opt, 0x10b)
	b[opt+2], b[opt+3] = 14, 20 // linker 14.20
	le32(opt+16, 0x1010)        // AddressOfEntryPoint
	le32(opt+28, 0x400000)      // ImageBase
	le32(opt+36, 0x200)         // FileAlignment
	le16(opt+68, 2)             // subsystem GUI
	le32(opt+92, 16)            // NumberOfRvaAndSizes
	le32(opt+96, 0x2100)        // export dir
	le32(opt+100, 0x40)
	le32(opt+104, 0x2000) // import dir
	le32(opt+108, 0x28)
	sec := opt + 0xE0
	copy(b[sec:], ".text")
	le32(sec+8, 0x1000)
	le32(sec+12, 0x1000)
	le32(sec+16, 0x400)
	le32(sec+20, 0x400)
	le32(sec+36, 0x60000020)
	sec += 40
	copy(b[sec:], ".rdata")
	le32(sec+8, 0x400)
	le32(sec+12, 0x2000)
	le32(sec+16, 0x400)
	le32(sec+20, 0x800)
	le32(sec+36, 0x40000040)
	// 入口のコード
	copy(b[0x410:], "\x55\x8B\xEC\x6A\xFF")
	// 取り込み: 記述子（rva 0x2000 = file 0x800）
	le32(0x800, 0x2040)    // OriginalFirstThunk
	le32(0x800+12, 0x2080) // Name
	le32(0x800+16, 0x2040) // FirstThunk
	le32(0x840, 0x20A0)    // thunk → hint/name
	copy(b[0x880:], "KERNEL32.dll\x00")
	copy(b[0x8A2:], "IsDebuggerPresent\x00")
	// 書き出し（rva 0x2100 = file 0x900）
	le32(0x900+24, 1)      // NumberOfNames
	le32(0x900+32, 0x2140) // AddressOfNames
	le32(0x940, 0x2150)
	copy(b[0x950:], "Crash\x00")
	return b
}

func TestYARA_PEModule(t *testing.T) {
	pe := buildTestPE()
	notPE := []byte("# ~/.bash_logout\n\n")
	// 入口と同じバイト列を、入口ではない所にだけ持つ PE
	moved := buildTestPE()
	copy(moved[0x410:], "\x90\x90\x90\x90\x90")
	copy(moved[0x600:], "\x55\x8B\xEC\x6A\xFF")

	tests := []struct {
		name string
		cond string
		str  string
		pe   bool
		not  bool
		mov  bool
	}{
		{"$ at pe.entry_point", "$ep at pe.entry_point", `$ep = { 55 8B EC 6A FF }`, true, false, false},
		{"for any of : $ at pe.entry_point", "for any of ($*) : ( $ at pe.entry_point )",
			`$a1 = { 55 8B EC } $a2 = { CC CC CC }`, true, false, false},
		{"for all of : $ at pe.entry_point", "for all of ($*) : ( $ at pe.entry_point )",
			`$a1 = { 55 8B EC } $a2 = { CC CC CC }`, false, false, false},
		{"headers", "pe.number_of_sections == 2 and pe.machine == pe.MACHINE_I386 and pe.characteristics & pe.EXECUTABLE_IMAGE and pe.timestamp == 0x5F000000", "", true, false, true},
		{"optional header", "pe.linker_version.major == 14 and pe.linker_version.minor == 20 and pe.image_base == 0x400000 and pe.subsystem == pe.SUBSYSTEM_WINDOWS_GUI and pe.entry_point_raw == 0x1010", "", true, false, true},
		{"predicates", "pe.is_32bit() and not pe.is_64bit() and not pe.is_dll()", "", true, false, true},
		{"imports dll+func (dll is case-insensitive)", `pe.imports("kernel32.dll", "IsDebuggerPresent")`, "", true, false, true},
		{"imports other func", `pe.imports("kernel32.dll", "VirtualAlloc")`, "", false, false, false},
		{"imports count as bool", `pe.imports("KERNEL32.DLL")`, "", true, false, true},
		{"exports", `pe.exports("Crash")`, "", true, false, true},
		{"for i in sections", `for any i in (0..pe.number_of_sections - 1) : (pe.sections[i].name == ".rdata" and pe.sections[i].raw_data_offset == 0x800)`, "", true, false, true},
		{"for all i in sections", `for all i in (0..pe.number_of_sections - 1) : (pe.sections[i].virtual_size >= 0x400)`, "", true, false, true},
		{"undefined is not negated into true", "not (pe.number_of_sections == 3)", "", true, false, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			body := "rule r { "
			if tc.str != "" {
				body += "strings: " + tc.str + " "
			}
			body += "condition: " + tc.cond + " }"
			s := NewYARAScanner()
			_ = s.LoadRules(`import "pe"` + "\n" + body)
			if sk := s.Skipped(); len(sk) != 0 {
				t.Fatalf("読み込まれませんでした: %v", sk)
			}
			check := func(label string, data []byte, want bool) {
				if got := len(s.ScanBytes(data)) == 1; got != want {
					t.Errorf("%s: match = %v, want %v", label, got, want)
				}
			}
			check("PE", pe, tc.pe)
			check("PE でない", notPE, tc.not)
			check("入口が別の PE", moved, tc.mov)
		})
	}
}

// 壊れた PE（途中で切れている・e_lfanew が外を指す）で落ちず、値は未定になる。
func TestYARA_PEModuleTruncatedIsUndefined(t *testing.T) {
	s := NewYARAScanner()
	_ = s.LoadRules(`rule a { condition: pe.entry_point >= 0 }
rule b { condition: pe.imports("kernel32.dll", "IsDebuggerPresent") }
rule c { condition: for any i in (0..pe.number_of_sections - 1) : (pe.sections[i].name == ".text") }`)
	if sk := s.Skipped(); len(sk) != 0 {
		t.Fatalf("skipped: %v", sk)
	}
	full := buildTestPE()
	for _, cut := range []int{0x3E, 0x44, 0x60, 0x140, 0x400, 0x850, 0x8A8} {
		got := s.ScanBytes(full[:cut])
		for _, m := range got {
			if m.RuleName == "b" && cut < 0x8B4 {
				t.Errorf("cut=%#x: 取り込み表が途中で切れているのに一致しました", cut)
			}
		}
	}
	bad := buildTestPE()
	binary.LittleEndian.PutUint32(bad[0x3C:], 0xFFFFFFF0)
	if got := s.ScanBytes(bad); len(got) != 0 {
		t.Errorf("e_lfanew が外を指す PE に一致: %v", got)
	}
}

// pe のうち扱わない項目は、引き続き読み込まずに数える。
func TestYARA_PEModuleUnsupportedMembersAreSkipped(t *testing.T) {
	for _, cond := range []string{
		`pe.imphash() == "abc"`,
		`pe.number_of_resources > 0`,
		`pe.version_info["FileVersion"] == "1"`,
		`pe.imports("kernel32.dll", 5)`,
		`pe.overlay.size > 0`,
		`pe.sections[0].entropy > 7`,
	} {
		s := NewYARAScanner()
		_ = s.LoadRules(`rule r { condition: ` + cond + ` }`)
		sk := s.Skipped()
		if s.RuleCount() != 0 || len(sk) != 1 || !strings.Contains(sk[0].Reason, "pe") {
			t.Errorf("%s: count=%d skipped=%v", cond, s.RuleCount(), sk)
		}
	}
}
