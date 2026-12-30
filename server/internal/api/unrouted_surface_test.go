package api

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// **ハンドラの面がまるごと、どのルートからも指されないまま残らないこと。**
//
// ── なぜ要るか ──────────────────────────────────────────────────────
//
// `CorrelationIncidentsHandler` は 5 メソッドすべてが未登録だった。
// 一覧・取得・状態変更・ルール一覧・統計が揃っていて、**中身は普通に
// 動くように書かれている。** 登録だけが無い。
//
// これは読み間違いを生む。実際、この検査を書く直前に、私は
// `UpdateCorrelatedIncidentStatus` が保存できなくても 200 を返すのを
// 「アナリストが resolved にしたインシデントが再起動で開き直る」と報告した。
// **届く経路が無いので、その被害は起きない。** ハンドラの中身だけを読んで
// 登録を確かめなかった。
//
// 生きている宛先は `PATCH /api/v1/incidents/:id/status`
// (`IncidentHandler.Transition`) の方で、そちらは同期で 404 と 500 を返す。
// フロントは #673 で既に付け替えてあった。
//
// ── 測り方 ──────────────────────────────────────────────────────────
//
// `gin.Context` を取るメソッドを集め、その名前が `internal/api` の
// 登録コードに現れるかを見る。**1 本ずつの未登録は責めない** ——
// 実測で 74 本あり、内部から呼ばれているものや、これから繋ぐものが混ざる。
//
// 責めるのは**型のメソッドが全部未登録**のとき。面ごと宙に浮いている。
//
// ── この検査が見落とす向き ──────────────────────────────────────────
//
// 名前だけの照合なので、**同名のメソッドが別の型にもあると、生きている方の
// 登録に当たって「登録済み」に見える。** 偽陰性の向きに倒れる。
// （`UpdateLastUsed` が `apikeys.Manager` と `store.APIKeyStore` の両方に
// あり、片方だけが使われている例が実在する。）
//
// DB は要らない。**丸ごと skip して ok を返すことはない。**
func TestNoHandlerSurfaceIsEntirelyUnrouted(t *testing.T) {
	handlerDir := filepath.Join("handlers")
	entries, err := os.ReadDir(handlerDir)
	if err != nil {
		t.Fatalf("handlers ディレクトリを読めません: %v", err)
	}

	methodRe := regexp.MustCompile(`(?m)^func\s+\(\s*\w+\s+\*(\w+)\s*\)\s+(\w+)\s*\(\s*\w+\s+\*gin\.Context\s*\)`)

	type method struct{ typ, name, file string }
	var methods []method
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		src, err := os.ReadFile(filepath.Join(handlerDir, e.Name()))
		if err != nil {
			t.Fatalf("%s を読めません: %v", e.Name(), err)
		}
		for _, m := range methodRe.FindAllStringSubmatch(string(src), -1) {
			methods = append(methods, method{typ: m[1], name: m[2], file: e.Name()})
		}
	}

	// 走査が空振りしていないこと。**0 本を「違反なし」と読まない。**
	if len(methods) < 110 {
		t.Fatalf("ハンドラのメソッドが %d 本しか見つかりません。"+
			"走査が壊れています（実測 1,600 本超）", len(methods))
	}

	// 登録側。`internal/api` の _test.go を除く .go すべて。
	var routed strings.Builder
	apiFiles, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("api ディレクトリを読めません: %v", err)
	}
	for _, e := range apiFiles {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		src, err := os.ReadFile(e.Name())
		if err != nil {
			t.Fatalf("%s を読めません: %v", e.Name(), err)
		}
		routed.WriteString(srcscan.Code(src))
	}
	reg := routed.String()
	if !strings.Contains(reg, ".GET(") {
		t.Fatal("登録コードを読めていません。走査が壊れています")
	}

	all := map[string][]method{}
	for _, m := range methods {
		all[m.typ] = append(all[m.typ], m)
	}

	var offenders []string
	for typ, ms := range all {
		allDead := true
		for _, m := range ms {
			// **括弧を付けて探さないこと。** 登録は
			// `ce.GET("", s.handlers.X.List)` のようにメソッド"値"を渡すので、
			// `.List(` は現れない。最初そう書いて、生きている 11 個の面を
			// 「全部未登録」と報告した。
			if regexp.MustCompile(`\.` + regexp.QuoteMeta(m.name) + `\b`).MatchString(reg) {
				allDead = false
				break
			}
		}
		if allDead {
			offenders = append(offenders, typ+" ("+ms[0].file+", "+strconv.Itoa(len(ms))+" 本すべて未登録)")
		}
	}

	if len(offenders) > 0 {
		t.Errorf("**どのルートからも指されていないハンドラの面があります。**\n"+
			"中身が書いてあるので「在る機能」に見えますが、届く経路がありません。\n"+
			"繋ぐか消すかしてください。読む人が実装済みと誤解します。\n\n  %s",
			strings.Join(offenders, "\n  "))
	}
}
