package rulebundle

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

// names は目印（orderMarker）を除いた並びを返す。
func names(rs []Rule) []string {
	out := []string{}
	for _, r := range rs {
		if r.Name != orderMarker.Name {
			out = append(out, r.Name)
		}
	}
	return out
}

func hasMarker(rs []Rule) bool {
	for _, r := range rs {
		if r.Name == orderMarker.Name {
			return true
		}
	}
	return false
}

// 参照先が名前順で後ろに来るルールでも、一式の中では参照先が先に来ること。
//
// **端末は一式を YARA の順に 1 本の文字列へ連結して読み、先に定義された
// ルールしか参照できない**（agent の rulebundle.RuleText と
// scanner.parseYARAText。本物の YARA も前方参照を許さない）。名前順のまま
// 配ると、Yara-Rules/rules の公開ルール同士の参照のうち参照先が後ろに来る
// ものは、端末で「知らない識別子（未定義のルール）」として読み込まれず、
// 画面に「未評価」として出る。
func TestBuildPutsReferencedRulesFirst(t *testing.T) {
	uses := Rule{Name: "APT_Uses_Base", Content: `rule APT_Uses_Base {
  strings:
    $a = "x"
  condition:
    $a and Zeus_Base
}`}
	base := Rule{Name: "Zeus_Base", Content: `rule Zeus_Base { condition: uint16(0) == 0x5A4D }`}

	b, err := Build([]Rule{uses, base}, time.Now())
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if got, want := names(b.YARA), []string{"Zeus_Base", "APT_Uses_Base"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("参照先が後ろにある。**端末では APT_Uses_Base が未定義の参照で読み込まれない**\n  got  %v\n  want %v", got, want)
	}
	if len(b.Cycles) != 0 {
		t.Errorf("循環は無いはず: %v", b.Cycles)
	}
}

// 版は端末と同じ数え方（名前順）で、しかも名前順の一式とは違う版になること。
//
// **端末の ComputeVersion は名前で並べ直してから数える**（agent の
// rulebundle/bundle.go）。サーバが依存順のまま数えると、配布済みの端末は
// 正しい一式を「版が違う」として捨てる。逆に、並べ替える前と同じ版のままだと、
// 名前順の一式を導入済みの端末は「同じ版」として取り直さず（304）、
// 並べ替えが届かない。目印のルールで版を変える。
func TestDependencyOrderChangesTheVersionTheEndpointComputes(t *testing.T) {
	uses := Rule{Name: "a_uses", Content: "rule a_uses { condition: z_base }"}
	base := Rule{Name: "z_base", Content: "rule z_base { condition: true }"}

	b, err := Build([]Rule{uses, base}, time.Now())
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if got := names(b.YARA); got[0] != "z_base" {
		t.Fatalf("前提が崩れている（並べ替わっていない）: %v", got)
	}
	// 端末と同じ数え方: 受け取った YARA を名前順に並べ直して数える。
	endpoint, err := version(b.YARA)
	if err != nil {
		t.Fatalf("version: %v", err)
	}
	if b.Version != endpoint {
		t.Errorf("端末の数える版と違う。**端末が正しい一式を捨てる**\n  got  %s\n  want %s", b.Version, endpoint)
	}
	before, err := version([]Rule{uses, base})
	if err != nil {
		t.Fatalf("version: %v", err)
	}
	if b.Version == before {
		t.Error("名前順の一式と同じ版。**導入済みの端末に並べ替えが届かない**")
	}
}

// 並べ替えが起きない一式には目印を入れないこと（版も今までと同じ）。
func TestNoMarkerWithoutReordering(t *testing.T) {
	rs := []Rule{
		{Name: "a", Content: "rule a { condition: true }"},
		{Name: "z", Content: "rule z { condition: a }"},
	}
	b, err := Build(rs, time.Now())
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if hasMarker(b.YARA) {
		t.Errorf("並べ替えていないのに目印がある: %v", b.YARA)
	}
	want, err := version(rs)
	if err != nil {
		t.Fatalf("version: %v", err)
	}
	if b.Version != want {
		t.Errorf("並べ替えていないのに版が変わった（端末が取り直す）")
	}
}

// for … in のループ変数は、同じ名前のルールがあっても参照ではないこと。
//
// 端末の走査器はループ変数をルール参照より先に解決する。参照と読むと、
// 正しく並んでいた参照（z → a）を逆にして、z を端末で未定義の参照にする。
func TestLoopVariablesAreNotRuleReferences(t *testing.T) {
	rs := []Rule{
		{Name: "a", Content: "rule a { condition: for any z in (1..2) : (z == 1) and for all k, v in (1..2) : (k == v) }"},
		{Name: "k", Content: "rule k { condition: true }"},
		{Name: "z", Content: "rule z { condition: a }"},
	}
	b, err := Build(rs, time.Now())
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if got, want := names(b.YARA), []string{"a", "k", "z"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("ループ変数を参照と読んだ: got %v want %v", got, want)
	}
	if len(b.Cycles) != 0 {
		t.Errorf("偽の循環: %v", b.Cycles)
	}
}

// 推移的な参照も解決し、参照の無いルールは名前順のまま動かないこと。
func TestDependencyOrderIsTransitiveAndOtherwiseByName(t *testing.T) {
	rs := []Rule{
		{Name: "a", Content: "rule a { condition: m }"},
		{Name: "b", Content: "rule b { condition: true }"},
		{Name: "m", Content: "rule m { condition: z or y }"},
		{Name: "y", Content: "rule y { condition: true }"},
		{Name: "z", Content: "rule z { condition: true }"},
	}
	b, err := Build(rs, time.Now())
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	// m の参照先は名前順（y, z）で、m の直前に引き上げる。
	if got, want := names(b.YARA), []string{"y", "z", "m", "a", "b"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

// 文字列の名前・文字列の中身・メタ・コメント・モジュールの項目は参照ではないこと。
//
// 参照と読み違えると、関係の無いルールが前へ動く（害は小さいが、
// 偽の循環を作ると循環の報告が嘘になる）。
func TestNonReferencesAreNotEdges(t *testing.T) {
	rs := []Rule{
		{Name: "a", Content: `rule a {
  meta:
    description = "looks like z"
  strings:
    $z = "z" // z
    /* z */
  condition:
    $z and #z > 1 and @z[1] < 10 and !z[1] == 1 and pe.z and "z" == "z"
}`},
		{Name: "z", Content: "rule z { condition: true }"},
	}
	b, err := Build(rs, time.Now())
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if got, want := names(b.YARA), []string{"a", "z"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("参照でない z を参照と読んだ: got %v", got)
	}
}

// 同じ行に載せた private rule（EDR_YARA_INLINE_PRIVATE_RULES=1 の取り込み）への
// 参照は、自分の中で片付いているので他の行を引き上げないこと。
func TestReferenceToOwnInlinedPrivateRuleIsNotAnEdge(t *testing.T) {
	part := "private rule part { condition: true }"
	rs := []Rule{
		{Name: "a", Content: part + "\n\nrule a { condition: part }"},
		{Name: "b", Content: part + "\n\nrule b { condition: part }"},
	}
	b, err := Build(rs, time.Now())
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if got, want := names(b.YARA), []string{"a", "b"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	if len(b.Cycles) != 0 {
		t.Errorf("循環は無いはず: %v", b.Cycles)
	}
}

// 循環は崩さず（ルールを落とさず）、報告すること。
//
// YARA は前方参照を許さないので、循環した参照はどの順に並べても解けない。
// 落とすと公開した人の知らないうちにルールが消える。残して名前を出す。
func TestCyclesAreKeptAndReported(t *testing.T) {
	rs := []Rule{
		{Name: "p", Content: "rule p { condition: q }"},
		{Name: "q", Content: "rule q { condition: p }"},
		{Name: "r", Content: "rule r { condition: true }"},
	}
	b, err := Build(rs, time.Now())
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if len(names(b.YARA)) != 3 {
		t.Fatalf("ルールが落ちた: %v", names(b.YARA))
	}
	if len(b.Cycles) != 1 || strings.Join(b.Cycles[0], ",") != "p,q" {
		t.Fatalf("循環の報告が違う: %v", b.Cycles)
	}
	raw, err := b.Marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(raw), "cycle") {
		t.Errorf("循環の報告が署名する列に入っている（端末と版の計算がずれる）: %s", raw)
	}
}
