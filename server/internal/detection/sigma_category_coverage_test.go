package detection

import (
	"fmt"
	"sort"
	"testing"
)

// 対応表が、ビルトインの宣言カテゴリを取りこぼしていないこと。
//
// **これは P4-9（カテゴリゲート全面有効化）の前提条件です。**
// categoryCompatible は「対応表に無いカテゴリ」を *どの種別とも両立しない* と
// 判定します。shadow mode の間は警告が出るだけですが、ゲートを有効化すると
// そのカテゴリを宣言したルールは **一切発火しなくなります。**
//
// 実際に起きていました。eventTypeCategories は「174 件のビルトインから作った
// （2026-07-20）」まま止まっており、その後増えた `registry_set` が漏れて
// いました。ルールは 303 件に増えています。**対応表はルール本体に自動では
// 追随しません。この検査だけが追随を強制します。**
func TestEveryBuiltinCategoryIsMapped(t *testing.T) {
	known := map[string]bool{}
	for _, cats := range eventTypeCategories {
		for _, c := range cats {
			known[c] = true
		}
	}

	e := NewSigmaEvaluator()
	if n := LoadBuiltinRules(e); n == 0 {
		t.Fatal("ビルトインが 1 件も読み込めていません。**走査が届いていない緑**です")
	}

	// 走査がルール本体に届いていることを、カテゴリ宣言の件数で確かめる。
	// 0 件なら「全部通った」ではなく「何も見ていない」。
	declared := 0
	missing := map[string][]string{}
	for _, cr := range e.rules {
		c := cr.Rule.LogSource.Category
		if c == "" {
			continue
		}
		declared++
		if !known[c] {
			missing[c] = append(missing[c], cr.Rule.Title)
		}
	}
	if declared < 100 {
		t.Fatalf("カテゴリを宣言したビルトインが %d 件しかありません。"+
			"解析が壊れている可能性があります（監査時点では 303 件）", declared)
	}

	if len(missing) > 0 {
		cats := make([]string, 0, len(missing))
		for c := range missing {
			cats = append(cats, c)
		}
		sort.Strings(cats)
		msg := ""
		for _, c := range cats {
			sort.Strings(missing[c])
			msg += fmt.Sprintf("\n  category=%s (%d 件) 例: %s",
				c, len(missing[c]), missing[c][0])
		}
		t.Errorf("eventTypeCategories に無いカテゴリをビルトインが宣言しています。"+
			"**ゲートを有効化すると、これらは一度も発火しません。**"+
			"\nsigma_category.go の該当する種別に追加してください:%s", msg)
	}
}

// 追加した registry_set が、registry イベントと両立すること。
//
// registry イベントは「キー作成」と「値書き込み」を 1 種別で運ぶ
// （operation フィールドで区別する）ので、SigmaHQ が分けている
// registry_event / registry_set の **両方** を受け付ける必要があります。
func TestRegistrySetIsCompatibleWithRegistryEvents(t *testing.T) {
	for _, c := range []string{"registry_event", "registry_set"} {
		if !categoryCompatible("registry", c) {
			t.Errorf("registry イベントが %s と両立しません。"+
				"このカテゴリのルールはゲート有効化で消えます", c)
		}
	}
}
