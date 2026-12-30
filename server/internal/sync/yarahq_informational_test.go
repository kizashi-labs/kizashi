package sync

import "testing"

// 情報用（PECheck・PEiD）のルールは、autoEnable=true でも有効にしない。
// 取り込みはする（画面で見られる・手で有効にできる）が、配布の側でも外す。
func TestParseYARARulesNeverEnablesInformationalRules(t *testing.T) {
	src := "rule IsPE64 : PECheck\n{\n condition: uint16(0) == 0x5A4D\n}\n" +
		"rule Microsoft_Visual_Cpp_80_DLL: PEiD\n{\n condition: true\n}\n" +
		"rule Real_CVE_2017_0199 : RTF\n{\n condition: true\n}\n"
	for _, auto := range []bool{false, true} {
		for _, r := range parseYARARules([]byte(src), "packers/peid.yar", auto) {
			switch r.Name {
			case "IsPE64", "Microsoft_Visual_Cpp_80_DLL":
				if r.Enabled {
					t.Errorf("autoEnable=%v: 情報用の %s を有効にしました", auto, r.Name)
				}
			case "Real_CVE_2017_0199":
				if !r.Enabled {
					t.Errorf("autoEnable=%v: 推奨の %s が無効です", auto, r.Name)
				}
			}
		}
	}
}
