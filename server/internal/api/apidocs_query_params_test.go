package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// api-docs 画面に載っているクエリパラメータを、ハンドラが実際に読んでいるか。
//
// 既存の apidocs_routes_test.go は「検証しないもの: リクエスト/レスポンスの
// 形状、パラメータ名。これらは実装から機械的に導けないため」と書いている。
// **クエリパラメータに限れば導ける。** `c.Query("x")` / `c.DefaultQuery("x", …)`
// を読めばよく、ルートからハンドラ本体へ辿る仕掛けは既にこの package にある。
//
// 導けないまま放置した結果 (2026-09-07、#1054 で修正):
//
//	GET /api/v1/alerts             since / until / q を記載。実装は読まない
//	GET /api/v1/agents/:id/events  event_type / since / until を記載。
//	                               ListByAgent は page と per_page しか読まない
//
// **渡しても黙って無視される。** 利用者は絞り込んだつもりで全件を受け取り、
// エラーも出ない。ドキュメントが嘘をつく側の典型で、人手の突合でしか
// 気づけなかった。
//
// 見るのは「記載あり・実装なし」の向きだけ。逆向き（実装にあるが未記載）は
// 意図的に載せていない内部パラメータがあり、落とすと運用が回らない。
func TestAPIDocsQueryParamsAreReadByHandlers(t *testing.T) {
	root := repoRootFromAPIPkg(t)
	apiDir := filepath.Join(root, "server", "internal", "api")
	routerSrc := routerSourceWithRegistrars(t, apiDir)
	docsSrc := mustRead(t, filepath.Join(root, "frontend", "app", "admin", "api-docs", "page.tsx"))

	fieldTypes := handlerFieldTypes(t, apiDir)
	if len(fieldTypes) < 100 {
		t.Fatalf("ハンドラのフィールド対応の解析に失敗した可能性があります (フィールド数=%d)", len(fieldTypes))
	}
	routeHandlers := collectRouteHandlers(routerSrc)
	bodies := handlerBodies(t, root)

	// ヘルパ経由で読まれるものを取りこぼさない。一覧の絞り込みは
	// `alertFilterFromQuery(c)` が、期間はそこから `timeRangeParams(c)` が読むので、
	// 呼び出し側の本体に Query("from") は現れない。
	helpers := contextHelpers(t, filepath.Join(root, "server", "internal", "api", "handlers"))

	entryRe := regexp.MustCompile(`(?m)^ {8}method: '(\w+)',\r?\n {8}path: '([^']+)'`)
	entries := entryRe.FindAllStringSubmatchIndex(docsSrc, -1)
	if len(entries) < 40 {
		t.Fatalf("api-docs の抽出に失敗した可能性があります (抽出数=%d)", len(entries))
	}
	fieldMethodRe := regexp.MustCompile(`s\.handlers\.(\w+)\.(\w+)$`)

	var problems []string
	// resolved は「ルートからハンドラ本体まで辿れた GET エントリ」の数。
	// **床はこちらに置きます。** 判定したパラメータ数に床を置くと、記載を
	// 空にしただけで床を割り、解析が正常でも Fatalf します（実測: 記載を
	// 実装に合わせた結果 17 → 15 に減り、床 15 に接しました）。
	// 壊れたときに動くのは resolved の方です。
	resolved, checkedParams := 0, 0
	for i, e := range entries {
		method, path := docsSrc[e[2]:e[3]], docsSrc[e[4]:e[5]]
		if method != "GET" {
			continue // クエリで絞るのは GET だけ。POST/PUT は本文で受ける
		}
		expr, ok := routeHandlers[method+" "+normalizePath(path)]
		if !ok {
			continue // ルート不在は TestAPIDocsEndpointsAreRegistered が見る
		}
		fm := fieldMethodRe.FindStringSubmatch(expr)
		if fm == nil {
			continue // 無名関数
		}
		body, ok := bodies[fieldTypes[fm[1]]+"."+fm[2]]
		if !ok {
			continue
		}
		resolved++

		segEnd := len(docsSrc)
		if i+1 < len(entries) {
			segEnd = entries[i+1][0]
		}
		documented := docParams(docsSrc[e[1]:segEnd])
		if len(documented) == 0 {
			continue
		}

		read := helpers.queriesReadBy(body)
		// パスパラメータ（`:id`）はクエリではない。
		inPath := map[string]bool{}
		for _, m := range pathParamRe.FindAllStringSubmatch(path, -1) {
			inPath[m[1]] = true
		}

		for _, p := range documented {
			if inPath[p] {
				continue
			}
			checkedParams++
			if !read[p] {
				problems = append(problems, method+" "+path+" — `"+p+"`")
			}
		}
	}

	// **床が無いと、走査が壊れても緑のままになります。**
	// 実測 (2026-09-08): ハンドラ本体まで辿れた GET エントリは 25。
	// 半分を切ったら、ルート解決かハンドラ本体の取得が外れたと見るべきです。
	if resolved < 10 {
		t.Fatalf("走査が届いていません: ハンドラ本体まで辿れた GET エントリが %d 件。"+
			"ルート解決 (collectRouteHandlers) かハンドラ本体の取得 (handlerBodies) が"+
			"壊れている可能性があります", resolved)
	}

	sort.Strings(problems)
	for _, p := range problems {
		t.Errorf("%s は api-docs に記載されていますが、ハンドラが読んでいません。"+
			"**渡しても黙って無視されます** —— 利用者は絞り込んだつもりで全件を受け取り、"+
			"エラーも出ません。記載を消すか、実装で受けてください", p)
	}
	t.Logf("クエリパラメータ検査: 解決 %d エントリ / 判定 %d パラメータ", resolved, checkedParams)
}

// queryNames は本体が読むクエリパラメータ名を返す。
// ginHelpers は *gin.Context を第 1 引数に受ける補助関数（ハンドラでない関数と
// メソッド）の本体。鍵は関数名。
type ginHelpers map[string]string

func contextHelpers(t *testing.T, dir string) ginHelpers {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	out := ginHelpers{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src := mustRead(t, name)
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatalf("%s を parse できません: %v", name, err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || len(fn.Type.Params.List) == 0 {
				continue
			}
			star, ok := fn.Type.Params.List[0].Type.(*ast.StarExpr)
			if !ok {
				continue
			}
			if sel, ok := star.X.(*ast.SelectorExpr); !ok || sel.Sel.Name != "Context" {
				continue
			}
			// 同じ名前のメソッドが複数の型にあるので足し合わせる（読む側へ緩む）。
			out[fn.Name.Name] += src[fset.Position(fn.Body.Lbrace).Offset:fset.Position(fn.Body.Rbrace).Offset]
		}
	}
	if out["timeRangeParams"] == "" || out["alertFilterFromQuery"] == "" {
		t.Fatal("補助関数を読めていません（timeRangeParams / alertFilterFromQuery が無い）")
	}
	return out
}

// 補助関数の呼び出し。**第 1 引数が c のものだけ**を数える。
//
// 以前は「本体に `名前(` が現れるか」だけを見ていて、`c.Query("x")` が
// MetricsHistoryHandler.**Query** への呼び出しに化けていた。どのハンドラも
// `c.Query(` と書くので、そちらが読む from / to は全部の端点で「読んでいる」扱い
// —— 絞り込みを受けない端点の記載を、この検査は見逃せる状態だった。
var helperCallRe = regexp.MustCompile(`\b(\w+)\(c\b`)

// queriesReadBy は、本体と、そこから辿れる補助関数が読むクエリの名前を返す。
func (h ginHelpers) queriesReadBy(body string) map[string]bool {
	read, seen := map[string]bool{}, map[string]bool{}
	todo := []string{body}
	for len(todo) > 0 {
		b := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		for _, q := range queryNames(b) {
			read[q] = true
		}
		for _, m := range helperCallRe.FindAllStringSubmatch(b, -1) {
			if src, ok := h[m[1]]; ok && !seen[m[1]] {
				seen[m[1]] = true
				todo = append(todo, src)
			}
		}
	}
	return read
}

func queryNames(body string) []string {
	var out []string
	for _, m := range queryCallRe.FindAllStringSubmatch(body, -1) {
		out = append(out, m[1])
	}
	return out
}

var queryCallRe = regexp.MustCompile(`\.(?:Default)?Query\("([^"]+)"`)

// docParams は 1 エントリぶんの `parameters: [ … ]` から name を取り出す。
// 括弧の対応で範囲を決める —— 固定長で切ると次のエントリを巻き込む。
func docParams(seg string) []string {
	i := strings.Index(seg, "parameters:")
	if i < 0 {
		return nil
	}
	open := strings.IndexByte(seg[i:], '[')
	if open < 0 {
		return nil
	}
	open += i
	depth, end := 0, -1
	for j := open; j < len(seg); j++ {
		switch seg[j] {
		case '\'', '"', '`':
			j = skipQuoted(seg, j)
		case '[':
			depth++
		case ']':
			depth--
			if depth == 0 {
				end = j
			}
		}
		if end >= 0 {
			break
		}
	}
	if end < 0 {
		return nil
	}
	var out []string
	for _, m := range docNameRe.FindAllStringSubmatch(seg[open:end], -1) {
		out = append(out, m[1])
	}
	return out
}

var docNameRe = regexp.MustCompile(`\{\s*name:\s*'([^']+)'`)
