//go:build windows

package windows

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// TestEveryETWSessionIsWatchedOrExempt は、ETW セッションを張るファイルが
// 「registerETWLiveness で見張る」か「etwLivenessExempt に理由を書く」の
// どちらかであることを確かめる（P1-22 項目 4）。
//
// ★**以前は 9 本中 1 本しか見張っていなかった。** RemoteThread は
// キーワードの誤りで 3 か月半 1 件も届かず、セッションは Running のまま
// 端末は何も言わなかった。見張りの外に置くなら、置く理由を書かせる。
func TestEveryETWSessionIsWatchedOrExempt(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	superviseRe := regexp.MustCompile(`goSuperviseETWSession\(ctx,\s*(\w+),`)
	consts := map[string]string{} // 定数名 → セッション名
	constRe := regexp.MustCompile(`(?m)^\s*(\w+)\s*=\s*"(EDR-Agent-[^"]+)"`)
	type site struct{ file, constName string }
	var sites []site
	watched := map[string]bool{} // ファイル名 → registerETWLiveness を呼ぶか
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src := string(b)
		for _, m := range constRe.FindAllStringSubmatch(src, -1) {
			consts[m[1]] = m[2]
		}
		for _, m := range superviseRe.FindAllStringSubmatch(src, -1) {
			sites = append(sites, site{f, m[1]})
		}
		watched[f] = strings.Contains(src, "registerETWLiveness(ctx, ")
	}
	if len(sites) < 9 {
		// 走査が壊れて 0 本になったら、全部「問題なし」になってしまう。
		t.Fatalf("goSuperviseETWSession の呼び出しが %d 本しか見つかりません（9 本以上あるはず）。走査が壊れていませんか", len(sites))
	}

	seen := map[string]bool{}
	for _, s := range sites {
		name, ok := consts[s.constName]
		if !ok {
			t.Errorf("%s: セッション名の定数 %s の値を引けません", s.file, s.constName)
			continue
		}
		seen[name] = true
		_, exempt := etwLivenessExempt[name]
		switch {
		case watched[s.file] && exempt:
			t.Errorf("%s（%s）は見張っているのに etwLivenessExempt にも載っています。どちらかにしてください", name, s.file)
		case !watched[s.file] && !exempt:
			t.Errorf("%s（%s）は見張りに登録されておらず、etwLivenessExempt に理由もありません。"+
				"届いた件数を数えて registerETWLiveness するか、見張らない理由を書いてください", name, s.file)
		}
	}

	var stale []string
	for name := range etwLivenessExempt {
		if !seen[name] {
			stale = append(stale, name)
		}
	}
	sort.Strings(stale)
	if len(stale) > 0 {
		t.Errorf("etwLivenessExempt に、もう張っていないセッションが残っています: %v", stale)
	}
}
