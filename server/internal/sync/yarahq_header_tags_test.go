package sync

import (
	"reflect"
	"testing"
)

// 見出しの印（`rule x : A B {`）が DB の tags に入ること。
//
// 以前は見出しの「rule 名前」と次の 1 文字だけを extractYARATags に渡しており、
// 印は 1 つも残らなかった。2026-12-07、検証 EC2 の yara_rules 11,850 本のうち
// 見出しに印のある本は 8,128 本、DB の tags が空でないのは手で付けた 2 本だけだった。
func TestParseYARARulesKeepsHeaderTags(t *testing.T) {
	src := "rule IsPE64 : PECheck\n{\n condition: uint16(0) == 0x5A4D\n}\n" +
		"rule Two: AntiDebug DebuggerCheck {\n condition: true\n}\n" +
		"rule Plain {\n condition: true\n}\n" +
		"rule NoSpace:RAT{\n condition: true\n}\n"
	want := map[string][]string{
		"IsPE64":  {"PECheck"},
		"Two":     {"AntiDebug", "DebuggerCheck"},
		"Plain":   nil,
		"NoSpace": {"RAT"},
	}
	got := map[string][]string{}
	for _, r := range parseYARARules([]byte(src), "malware/x.yar", false) {
		if len(r.Tags) == 0 {
			got[r.Name] = nil
		} else {
			got[r.Name] = r.Tags
		}
	}
	for name, w := range want {
		g, ok := got[name]
		if !ok {
			t.Errorf("%s が取り込まれていません", name)
			continue
		}
		if !reflect.DeepEqual(g, w) {
			t.Errorf("%s: tags = %q, want %q", name, g, w)
		}
	}
}

// `memory` は運用者が「常時のメモリ走査に載せてよい」と決めた印
// （agent/internal/rulebundle.MemoryTag）。公開ルールの作者が見出しに書いた
// `memory`（メモリダンプ用、という意味）を、そのまま運用者の判断にしない。
//
// 公開ルールには 5 本ある（Cerberus・Ponmocup・MiniAsp3_mem …）。2026-12-07、
// 検証 EC2 では 5 本とも有効だった。印を通すと、次の同期と公開で 5 本が端末の
// 常時のメモリ走査に黙って載る。
func TestParseYARARulesDoesNotImportTheMemoryTag(t *testing.T) {
	src := "rule Cerberus : RAT memory\n{\n condition: true\n}\n" +
		"rule MiniAsp3_mem : MEMORY\n{\n condition: true\n}\n"
	rs := parseYARARules([]byte(src), "malware/RAT_Cerberus.yar", true)
	if len(rs) != 2 {
		t.Fatalf("%d 本（2 本のはず）", len(rs))
	}
	for _, r := range rs {
		switch r.Name {
		case "Cerberus":
			if !reflect.DeepEqual(r.Tags, []string{"RAT", "noisy"}) {
				t.Errorf("Cerberus: tags = %q, want [RAT noisy]（memory だけを落とし、他は残す。noisy は同期が付ける）", r.Tags)
			}
		case "MiniAsp3_mem":
			if len(r.Tags) != 0 {
				t.Errorf("MiniAsp3_mem: tags = %q, want []（大小を問わず memory は落とす）", r.Tags)
			}
		}
	}
}

// 印は category の推定にも効く（経路と名前で決まらないときの手がかり）。
func TestParseYARARulesUsesHeaderTagsForCategory(t *testing.T) {
	src := "rule Foo : Trojan\n{\n condition: true\n}\n"
	rs := parseYARARules([]byte(src), "malware/x.yar", false)
	if len(rs) != 1 || rs[0].Category != "trojan" {
		t.Fatalf("category = %+v, want trojan", rs)
	}
}
