package detection

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// 出荷する rulepacks が宣言するカテゴリも、対応表に載っていること。
//
// TestEveryBuiltinCategoryIsMapped の姉妹。**ビルトインだけを見ても足りません。**
// 実際に運用でカテゴリ不一致を出していたのはビルトインではなく DB ルールで、
// その正は rulepacks です（migrations でも Go のリテラルでもない）。
//
// 検証環境の DB 2,297 件を監査したところ、対応表に無いカテゴリを宣言している
// ルールが 24 件ありました（registry_delete 10 / dns 8 / host_integrity 3 /
// file_rename 1 / firewall 1 / registry_add 1）。ゲートを有効化すると、これらは
// **一度も発火しません。** うち host_integrity・dns・file_rename は git の
// rulepacks にも入っているので、この検査で捕まえられます。
//
// SigmaHQ から同期される残りの corpus はリポジトリに無いため、ここでは見えま
// せん。そちらは shadow mode の edr_sigma_category_mismatch_total で見ます。
func TestEveryRulepackCategoryIsMapped(t *testing.T) {
	known := map[string]bool{}
	for _, cats := range eventTypeCategories {
		for _, c := range cats {
			known[c] = true
		}
	}

	packs, err := filepath.Glob(filepath.Join(repoRootForCategoryTest(t), "rulepacks", "*.json"))
	if err != nil {
		t.Fatalf("rulepacks の列挙に失敗しました: %v", err)
	}
	if len(packs) == 0 {
		t.Fatal("rulepacks/*.json が 1 つも見つかりません。**走査が届いていない緑**です")
	}

	type pack struct {
		Rules []struct {
			Name    string `json:"name"`
			Content string `json:"content"`
		} `json:"rules"`
	}

	scanned := 0
	withCategory := 0
	missing := map[string][]string{}
	for _, p := range packs {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		var pk pack
		if err := json.Unmarshal(b, &pk); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		for _, r := range pk.Rules {
			scanned++
			rule, err := parseSigmaYAML(r.Content)
			if err != nil || rule == nil {
				continue // Sigma 以外（YARA 等）が混ざりうる
			}
			c := strings.ToLower(strings.TrimSpace(rule.LogSource.Category))
			if c == "" {
				continue
			}
			withCategory++
			if !known[c] {
				missing[c] = append(missing[c], r.Name)
			}
		}
	}

	// 走査がルールに届いていることを確かめる。0 件は「全部通った」ではなく
	// 「何も見ていない」。監査時点で 339 件中 294 件がカテゴリを宣言していた。
	if scanned < 100 || withCategory < 100 {
		t.Fatalf("走査が届いていません: scanned=%d withCategory=%d", scanned, withCategory)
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
			msg += fmt.Sprintf("\n  category=%s (%d 件) 例: %s", c, len(missing[c]), missing[c][0])
		}
		t.Errorf("eventTypeCategories に無いカテゴリを rulepacks が宣言しています。"+
			"**ゲートを有効化すると、これらは一度も発火しません。**"+
			"\nsigma_category.go の該当する種別に追加してください:%s", msg)
	}
}

// repoRootForCategoryTest はリポジトリのルートを返す。
//
// server/ からの相対パス決め打ちにしないのは、この種の検査が「実行場所が違って
// 何も走査せず緑」になる事故を何度も起こしているためです。
func repoRootForCategoryTest(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Skipf("git リポジトリではないため rulepacks を特定できません: %v", err)
	}
	return strings.TrimSpace(string(out))
}
