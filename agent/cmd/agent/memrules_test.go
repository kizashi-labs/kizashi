package main

import (
	"strings"
	"testing"

	"github.com/edr-platform/agent/internal/rulebundle"
)

// 台帳 P4-21: 常時の走査（メモリ走査）に、署名済みバンドルのルールが載ること。
//
// 検証そのもの（署名が違う・壊れた・古い物を断る）は internal/rulebundle の
// 試験が見ます。ここは「検証を通った物を渡されたら、何が走査に載るか」。

const opMemMarker = "op_memory_marker_p4_21"

func opBundle(version string, memTagged bool) *rulebundle.Bundle {
	mem := rulebundle.Rule{
		Name:    "Op_Memory_Rule",
		Content: "rule Op_Memory_Rule {\n strings:\n  $a = \"" + opMemMarker + "\"\n condition: any of them\n}",
	}
	if memTagged {
		mem.Tags = []string{"memory"}
	}
	return &rulebundle.Bundle{
		Version: version,
		YARA: []rulebundle.Rule{
			mem,
			{
				// ファイル用のルール。メモリには載らないこと。
				Name:    "Op_File_Rule",
				Content: "rule Op_File_Rule {\n strings:\n  $a = \"op_file_marker\"\n condition: any of them\n}",
			},
		},
	}
}

func has(names []string, want string) bool {
	for _, n := range names {
		if n == want {
			return true
		}
	}
	return false
}

func TestMemoryRuleSetStartsWithTheBuiltinsOnly(t *testing.T) {
	m := newMemoryRuleSet()
	if !has(m.scan([]byte("x in_memory_implant_test x")), "InMemory_Test_Implant") {
		t.Fatal("組み込みのメモリ用ルールが載っていません")
	}
	if got := m.scan([]byte(opMemMarker)); len(got) != 0 {
		t.Fatalf("バンドルを渡す前から運用者のルールに一致しています: %v", got)
	}
	if v, n := m.state(); v != "" || n != 0 {
		t.Fatalf("初期状態が空ではありません: version=%q extra=%d", v, n)
	}
}

// `memory` の印があるルールは載り、無いルールは載らない。組み込みは残る。
func TestMemoryRuleSetLoadsOnlyMemoryTaggedRules(t *testing.T) {
	m := newMemoryRuleSet()
	if err := m.ApplyBundle(opBundle("v1", true)); err != nil {
		t.Fatalf("適用できません: %v", err)
	}
	if !has(m.scan([]byte("..."+opMemMarker+"...")), "Op_Memory_Rule") {
		t.Fatal("**印のある運用者のルールが常時の走査に載っていません**")
	}
	if got := m.scan([]byte("op_file_marker")); has(got, "Op_File_Rule") {
		t.Fatal("**ファイル用のルールがメモリ走査に載りました**（誤検知で埋まる）")
	}
	if !has(m.scan([]byte("in_memory_implant_test")), "InMemory_Test_Implant") {
		t.Fatal("**組み込みのルールが消えました**")
	}
	if v, n := m.state(); v != "v1" || n != 1 {
		t.Fatalf("状態: version=%q extra=%d（v1 / 1 のはず）", v, n)
	}

	// 次の版で印が外れたら、メモリ走査からも外れる（組み込みは残る）。
	if err := m.ApplyBundle(opBundle("v2", false)); err != nil {
		t.Fatalf("適用できません: %v", err)
	}
	if has(m.scan([]byte(opMemMarker)), "Op_Memory_Rule") {
		t.Fatal("印を外した版でも、まだメモリ走査に載っています")
	}
	if !has(m.scan([]byte("in_memory_implant_test")), "InMemory_Test_Implant") {
		t.Fatal("**組み込みのルールが消えました**")
	}
}

// 同じ版を渡されても作り直さない（版が変わったときだけ入れ替える）。
func TestMemoryRuleSetDoesNotRebuildTheSameVersion(t *testing.T) {
	m := newMemoryRuleSet()
	if err := m.ApplyBundle(opBundle("v1", true)); err != nil {
		t.Fatal(err)
	}
	// 同じ版を名乗る別の中身。版は中身のハッシュなので本来起きないが、
	// 起きても入れ替えないこと（＝版で判断していること）を見る。
	if err := m.ApplyBundle(opBundle("v1", false)); err != nil {
		t.Fatal(err)
	}
	if !has(m.scan([]byte(opMemMarker)), "Op_Memory_Rule") {
		t.Fatal("同じ版なのに作り直しました")
	}
}

// 走査器が評価できないルールは、そのルールだけを読み込まない。組み込みと、
// 評価できる他のルールは載ったまま（1 本のために全部を捨てない・空にしない）。
//
// 以前の走査器は行単位で読み、1 行 64KB を超えると LoadRules ごと失敗した
// （bufio.Scanner）。いまは字句で読むので長い行も載る。
func TestMemoryRuleSetSkipsOnlyTheRulesItCannotEvaluate(t *testing.T) {
	m := newMemoryRuleSet()
	if err := m.ApplyBundle(opBundle("v1", true)); err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("x", 70<<10)
	b := &rulebundle.Bundle{Version: "v2", YARA: []rulebundle.Rule{
		{
			Name:    "Too_Long",
			Content: "rule Too_Long {\n strings:\n  $a = \"" + long + "\"\n condition: any of them\n}",
			Tags:    []string{"memory"},
		},
		{
			// math モジュールは扱わない。読み込まずに数える（一致にはしない）。
			Name:    "Uses_Math",
			Content: "rule Uses_Math {\n strings:\n  $a = \"zz\"\n condition: math.entropy(0, filesize) > 7 and $a\n}",
			Tags:    []string{"memory"},
		},
	}}
	if err := m.ApplyBundle(b); err != nil {
		t.Fatalf("評価できるルールまで載せられませんでした: %v", err)
	}
	if !has(m.scan([]byte(long)), "Too_Long") {
		t.Fatal("64KB を超える行のルールが載っていません")
	}
	if got := m.scan([]byte("zz zz")); len(got) != 0 {
		t.Fatalf("評価できないルールが一致しました: %v", got)
	}
	if !has(m.scan([]byte("in_memory_implant_test")), "InMemory_Test_Implant") {
		t.Fatal("**組み込みのルールが消えました**")
	}
	if sk := m.ys.Skipped(); len(sk) != 1 || sk[0].Name != "Uses_Math" {
		t.Fatalf("Skipped = %v, want [Uses_Math]", sk)
	}
}

// memoryRuleSet は rulebundle.Client へそのまま渡せる受け手であること。
var _ rulebundle.BundleApplier = (*memoryRuleSet)(nil)
