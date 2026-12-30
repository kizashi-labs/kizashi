package rulebundle

import (
	"testing"
	"time"
)

// 版は**中身だけ**から決まること。
//
// generated_at を混ぜると、同じ中身を作り直すたびに別の版になり、端末は
// 変わっていないルールを何度も取り直す。逆に時刻を混ぜないので、
// 「取り直しが要るか」が中身の変化と 1 対 1 になる。
func TestVersionDependsOnContentOnly(t *testing.T) {
	rules := []Rule{{Name: "a", Content: "rule A { condition: true }", Severity: "medium"}}

	b1, err := Build(rules, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	b2, err := Build(rules, time.Date(2026, 6, 30, 12, 34, 56, 0, time.UTC))
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if b1.Version != b2.Version {
		t.Errorf("時刻が違うだけで版が変わった。**端末が変わっていないルールを取り直す**\n  %s\n  %s",
			b1.Version, b2.Version)
	}
	if b1.GeneratedAt == b2.GeneratedAt {
		t.Error("generated_at が同じ。検査の前提が崩れている")
	}
}

// 並び順が違うだけでは版が変わらないこと。
//
// DB の返す順に依存すると、**同じ中身なのに版が変わる**。端末は毎回
// 取り直し、配布が無意味に増える。
func TestVersionIgnoresInputOrder(t *testing.T) {
	a := Rule{Name: "alpha", Content: "rule A { condition: true }"}
	b := Rule{Name: "beta", Content: "rule B { condition: false }"}

	v1, err := Build([]Rule{a, b}, time.Now())
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	v2, err := Build([]Rule{b, a}, time.Now())
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if v1.Version != v2.Version {
		t.Errorf("並び順だけで版が変わった\n  %s\n  %s", v1.Version, v2.Version)
	}
	if v1.YARA[0].Name != "alpha" {
		t.Errorf("並べ替えられていない: %s", v1.YARA[0].Name)
	}
}

// 中身が変われば版も変わること。**上の 2 本だけだと、版を定数にしても通る。**
func TestVersionChangesWithContent(t *testing.T) {
	base, err := Build([]Rule{{Name: "a", Content: "rule A { condition: true }"}}, time.Now())
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	for _, c := range []struct {
		name string
		r    Rule
	}{
		{"本文が違う", Rule{Name: "a", Content: "rule A { condition: false }"}},
		{"名前が違う", Rule{Name: "b", Content: "rule A { condition: true }"}},
		{"深刻度が違う", Rule{Name: "a", Content: "rule A { condition: true }", Severity: "high"}},
		{"タグが違う", Rule{Name: "a", Content: "rule A { condition: true }", Tags: []string{"x"}}},
	} {
		got, err := Build([]Rule{c.r}, time.Now())
		if err != nil {
			t.Fatalf("build(%s): %v", c.name, err)
		}
		if got.Version == base.Version {
			t.Errorf("%s のに版が同じ。**変わったルールが端末に届かない**", c.name)
		}
	}
}

// 空のルール集合でも版が決まること（0 本は「取得失敗」とは違う）。
func TestEmptyBundleStillHasAVersion(t *testing.T) {
	b, err := Build(nil, time.Now())
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if b.Version == "" {
		t.Error("空のバンドルに版が無い。**「ルールが 0 本」と「まだ作れていない」が区別できない**")
	}
	if len(b.YARA) != 0 {
		t.Errorf("空のはずが %d 本", len(b.YARA))
	}
}

// 署名するバイト列と配るバイト列が同じであること。
func TestMarshalIsStable(t *testing.T) {
	b, err := Build([]Rule{{Name: "a", Content: "x"}}, time.Now())
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	first, err := b.Marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	second, err := b.Marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if string(first) != string(second) {
		t.Error("**同じバンドルから違うバイト列が出た。** 署名した列と配る列が" +
			"ずれると、検証だけが落ちる")
	}
}
