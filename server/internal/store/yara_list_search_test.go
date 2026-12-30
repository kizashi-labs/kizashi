package store_test

import (
	"context"
	"sort"
	"testing"

	"github.com/edr-platform/server/internal/store"
)

// LIKE の特殊文字は文字どおりの 1 文字に直す（DB 不要）。
func TestEscapeLikePattern(t *testing.T) {
	cases := map[string]string{
		"test_rule": `test\_rule`,
		"100%":      `100\%`,
		`a\b`:       `a\\b`,
		`\%_`:       `\\\%\_`,
		"Mimikatz":  "Mimikatz",
		"":          "",
		"日本語_ルール":   `日本語\_ルール`,
	}
	for in, want := range cases {
		if got := store.EscapeLikePattern(in); got != want {
			t.Errorf("EscapeLikePattern(%q) = %q, want %q", in, got, want)
		}
	}
}

// 管理画面の検索欄は YARAStore.List の Search に入る。名前の部分一致（大小無視）で
// 絞り、`_` と `%` はワイルドカードにならず、有効・無効の絞り込みと組み合わさる。
func TestYARAListSearchByName(t *testing.T) {
	db := covTestDB(t)
	ctx := context.Background()
	ys := store.NewYARAStore(db.Pool())
	sfx := uuidNewStr()[:8]

	target := "srch" + sfx + "_test_rule"       // 探したい 1 本
	lookalike := "srch" + sfx + "XtestXrule"    // `_` がワイルドカードなら当たってしまう
	disabled := "srch" + sfx + "_test_rule_off" // 無効
	percent := "srch" + sfx + "_100%_done"      // `%` を文字として含む
	all := []string{target, lookalike, disabled, percent}
	t.Cleanup(func() {
		_, _ = db.Pool().Exec(context.Background(), `DELETE FROM yara_rules WHERE name = ANY($1)`, all)
	})
	for _, n := range all {
		if _, err := ys.Upsert(ctx, store.UpsertYARARuleInput{Name: n,
			Content: "rule x { condition: true }", Enabled: n != disabled, Severity: "low"}); err != nil {
			t.Fatalf("Upsert %s: %v", n, err)
		}
	}
	// 有効・無効を明示して揃える（Upsert の既存行の扱いに依らないように）
	if _, err := db.Pool().Exec(ctx, `UPDATE yara_rules SET enabled = (name <> $2) WHERE name = ANY($1)`, all, disabled); err != nil {
		t.Fatal(err)
	}

	names := func(f store.YARAListFilter) ([]string, int) {
		t.Helper()
		f.Limit = 200
		rules, total, err := ys.List(ctx, f)
		if err != nil {
			t.Fatalf("List(%+v): %v", f, err)
		}
		var out []string
		for _, r := range rules {
			out = append(out, r.Name)
		}
		sort.Strings(out)
		return out, total
	}
	eq := func(label string, got []string, gotTotal int, want ...string) {
		t.Helper()
		sort.Strings(want)
		if len(got) != len(want) || gotTotal != len(want) {
			t.Fatalf("%s: got %v (total=%d), want %v", label, got, gotTotal, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("%s: got %v, want %v", label, got, want)
			}
		}
	}

	// `_` は文字どおり。lookalike（XtestX）は当たらない
	got, total := names(store.YARAListFilter{Search: sfx + "_test_rule"})
	eq("`_` を含む検索", got, total, target, disabled)

	// 大小を無視する部分一致・前後の空白は落とす
	got, total = names(store.YARAListFilter{Search: "  SRCH" + sfx + "_TEST_RULE  "})
	eq("大小・空白", got, total, target, disabled)

	// 有効・無効の絞り込みと組み合わさる（件数もその範囲で数える）
	on := true
	got, total = names(store.YARAListFilter{Search: sfx + "_test_rule", Enabled: &on})
	eq("検索＋有効のみ", got, total, target)
	off := false
	got, total = names(store.YARAListFilter{Search: sfx + "_test_rule", Enabled: &off})
	eq("検索＋無効のみ", got, total, disabled)

	// `%` は文字どおり。`%` を含む 1 本だけが当たる
	got, total = names(store.YARAListFilter{Search: sfx + "_100%"})
	eq("`%` を含む検索", got, total, percent)

	// 共通の接頭辞なら 4 本すべて
	got, total = names(store.YARAListFilter{Search: "srch" + sfx})
	eq("接頭辞", got, total, all...)
}
