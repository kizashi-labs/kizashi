package api

import (
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// 経路を登録しているルータのソースを 1 か所で列挙します。
//
// **走査範囲そのものがゲートです。** ここが部分集合になると、
// 下の検査群は「見ていないファイルの登録」を黙って見逃したまま
// 緑になります。実行されない緑は判定ではありません。
//
// 実測 (2026-10-20): この package の route 検査 9 本が
// `{router.go, routes_noncore.go, routes_commercial.go}` を手で並べて
// いて、**router_agent_auth.go と routes_sso.go を見ていませんでした。**
// 台帳検査の routeFiles は `routes_*.go` を glob していたので
// routes_sso.go は入るものの、`router.go` が決め打ちなので
// router_agent_auth.go は同じく外れていました。
//
// なので列挙は `router*.go` + `routes*.go` の glob 1 本に揃えます。
// 新しいルータのファイルが増えれば自動で入り、glob が壊れて減れば
// 下限で落ちます。
func routeFiles(t *testing.T) []string {
	t.Helper()
	seen := map[string]bool{}
	var files []string
	for _, pat := range []string{"router*.go", "routes*.go"} {
		matches, err := filepath.Glob(pat)
		if err != nil {
			t.Fatalf("経路ファイルを列挙できません (%s): %v", pat, err)
		}
		for _, m := range matches {
			if strings.HasSuffix(m, "_test.go") || seen[m] {
				continue
			}
			seen[m] = true
			files = append(files, m)
		}
	}
	sort.Strings(files)
	// **0 件や部分集合で「全部緑」を通さないための下限です。**
	// 2026-10-20 時点の実物は 5 本（router.go, router_agent_auth.go,
	// routes_commercial.go, routes_noncore.go, routes_sso.go）。
	if len(files) < 4 {
		t.Fatalf("ルータのソースを %d 本しか見つけられませんでした: %v。走査が届いていません", len(files), files)
	}
	return files
}

// routerSources は routeFiles の中身を、**注記を落として**連結して返します。
// 「この綴りの登録があること」を文字列で確かめる検査群が使います。
//
// 注記を落とすのは srcscan で、注記に同じ綴りがあっても登録とは数えないため
// です（台帳 P4-22）。★mustRead 自体には通さない —— mustRead の結果を
// go/parser で読む呼び出しがあり、srcscan.Code は行頭が `*` の行（ポインタを
// 外す式の継続行）まで落とすので、Go として壊れる（2026-12-08 実測）。
func routerSources(t *testing.T) string {
	t.Helper()
	var b strings.Builder
	for _, f := range routeFiles(t) {
		code, err := srcscan.ReadCode(f)
		if err != nil {
			t.Fatalf("%s を読めません: %v", f, err)
		}
		b.WriteString(code)
		b.WriteByte('\n')
	}
	return b.String()
}
