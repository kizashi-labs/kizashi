package api

// 画面が読む項目名を、サーバが一度も出さない —— それを数える。
//
// ## なぜ要るのか
//
// 未ルート台帳 (testdata/frontend_route_gaps.txt) は **404 になる呼び出し**
// しか見ない。**200 を返すが形が噛み合っていない**呼び出しは 1 件も映らない。
//
// 実測 (2026-10-14, #1500): `/endpoints/tags/all` は GET のルートが在り
// 200 を返していたが、
//
//	サーバ  {tag,  color, agent_count}
//	画面    {id, name, color, endpoint_count}
//
// **color 以外すべて名前が違い、id は返っていなかった。** 本番ではタグ名も
// 台数も undefined、`key={tag.id}` も undefined（React のキー重複）、
// `agents.includes(selectedTag.name)` は常に空振り。USE_MOCK のときだけ
// `m(MOCK_TAGS)` が綺麗な値を出すので、**開発では完璧に見えていた。**
//
// 台帳も、フロント側の `UNROUTED_*_CEILING` も、`swallowed-reads` も、
// どれもこれを見ていない。**「届いている」と「正しい」は別**で、後者を
// 数える仕組みがどこにも無かった。
//
// ## 何を数えているか
//
// `apiFetch<T>('/api/v1/...')` の T の項目名のうち、そのパスを担当する
// ハンドラを**宣言しているファイル**に一度も現れないもの。
//
// キーの集め方をファイル全体にしているのは意図的。応答の型を別の構造体に
// 切り出すのは普通なので、関数の中だけ見ると**直っているものを違反として
// 並べる**（走査が壊れているのに木が壊れているように見える、という最悪の
// 形）。広く取るぶん見逃しは増えるが、**出た指摘は本物**になる。
//
// ## 走査範囲がこのゲートの正体
//
// 実測 (2026-10-15):
//
//	フロントの読み取り 1541 件のうち
//	  型が同じファイルの interface   262   ← 見る
//	  無名の型（その場で読める）      118   ← 見る
//	  型引数なし・別ファイルの型      488   ← 見ない（契約が書かれていない）
//	  パスがリテラルでない           553   ← 見ない（今は）
//
// **4 分の 1 しか見ていない。** 下の自己検査がこの数を固定しているのは、
// 抽出が壊れて 0 件になっても緑になるのを防ぐため。`${id}` を含むパスを
// ルートの `:id` に寄せれば D の 553 件に手が届くが、**それは別の変更**
// （寄せ方を間違えると別のルートのハンドラと突き合わせて誤検知になる）。

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// ─── フロント側: 型つきの読み取りを拾う ──────────────────────────────

// typedCall は「型引数つき・パスがリテラル」の読み取り 1 件。
type typedCall struct {
	path   string   // /api/v1/endpoints/tags/all
	fields []string // 画面が読む項目名（再帰で解いた葉）
	file   string
	line   int
	// viaCast は `apiFetch(...) as Promise<T>` の形で見つけたもの。
	// ★**この形は型引数の走査に映りません。** 件数の床を別に置いて、
	// 正規表現が壊れたときに気づけるようにします。
	viaCast bool
}

// apiFetch<T>('/api/v1/...') と apiFetchList<T>(...)。
//
// 型引数は 1 段だけ入れ子を許す（`<{ a: B[] }>` のため）。パスは
// リテラルだけ。`${...}` を含むものは別の変更で扱う。
var typedCallRe = regexp.MustCompile(
	"apiFetch(?:List)?\\s*<((?:[^<>]|<[^<>]*>)*)>\\s*\\(\\s*[`'\"](/api/[^`'\"$]*)[`'\"]")

// 型引数ではなく**キャスト**で型をつける書き方。
//
//	apiFetch('/api/v1/playbooks') as Promise<Playbook[]>
//	apiFetch('/api/v1/search', {...}) as Promise<SearchResponse>
//
// ★**これは型引数の走査に映りません。** `apiFetch<T>(` を探していたので、
// キャストで書かれた呼び出しは**1 件も数えられていませんでした**
// （実測 2026-10-19: 6 か所。`admin/playbooks` の食い違いが台帳に 1 行も
// 無かったのはこれが理由）。[[走査範囲がゲートの正体]]
//
// 第 2 引数（`{ method: ... }`）を跨ぐので、`)` までを緩く読みます。
// 入れ子の括弧は許しません —— 許すと次の呼び出しまで飲み込みます。
// castCallRes はキャストで型をつけた読み取り。(パス, 型) の順で捕まえます。
//
// 行末まで見るので、`.then(...)` を挟む書き方も拾えます。**型の終わりを
// 行末で決める**のが要点で、`;` を終端にすると
// `{ data: T[]; total: number }` を途中で切ります（実測で切った）。
var castCallRes = []*regexp.Regexp{
	regexp.MustCompile("(?m)apiFetch(?:List)?\\s*\\(\\s*[\x60'\"](/api/[^\x60'\"$]*)[\x60'\"].*?as\\s+Promise\\s*<(.+)>\\s*[,;)]?\\s*$"),
	regexp.MustCompile("(?m)apiFetch(?:List)?\\s*\\(\\s*[\x60'\"](/api/[^\x60'\"$]*)[\x60'\"][^()]*\\)\\s*as\\s+([A-Za-z_$][\\w$.]*|\\{.+\\})\\s*[,;]?\\s*$"),
}

// interface Foo { ... } の中身。
var ifaceRe = regexp.MustCompile(`(?m)^\s*(?:export\s+)?interface\s+([A-Za-z_$][\w$]*)\s*\{`)

// 項目の宣言。`name?: string` / `endpoint_count: number`。
//
// ★**行頭だけでは足りません。** 以前は `(?m)^\s*...` で行頭に錨を
// 下ろしていたので、`{ id: string; name: string }` のように**1 行に
// 並んだ項目を 1 つしか拾えませんでした**（本物の .tsx は複数行なので
// 実測では動き、単体検査を書いて初めて出た）。行頭・`{`・`;`・`,` の
// どれかの直後を項目の始まりとして見ます。
var fieldRe = regexp.MustCompile(`(?m)(?:^|[{;,])\s*([a-zA-Z_][\w]*)\s*\??\s*:`)

// ifaceBodies はファイル内の interface 名 → 本文。
func ifaceBodies(src string) map[string]string {
	out := map[string]string{}
	for _, m := range ifaceRe.FindAllStringSubmatchIndex(src, -1) {
		name := src[m[2]:m[3]]
		// 本文を波括弧の対応で切る
		depth := 0
		start := -1
		for i := m[1] - 1; i < len(src); i++ {
			switch src[i] {
			case '{':
				if depth == 0 {
					start = i + 1
				}
				depth++
			case '}':
				depth--
				if depth == 0 {
					out[name] = src[start:i]
					i = len(src)
				}
			}
		}
	}
	return out
}

// fieldsOf は型引数の項目名を解く。
//
// `{ tags: EndpointTag[] }` のように中で別の interface を指す形があるので、
// 名前が解けるかぎり再帰する。深さを切るのは循環参照のため。
func fieldsOf(targ string, bodies map[string]string, depth int) []string {
	if depth > 3 {
		return nil
	}
	targ = strings.TrimSpace(targ)
	// 共用体は左側だけ見る（`{ groups?: G[] } | G[]`）
	if i := strings.Index(targ, "|"); i >= 0 && !strings.Contains(targ[:i], "{") {
		targ = strings.TrimSpace(targ[:i])
	}
	body := ""
	switch {
	case strings.HasPrefix(targ, "{"):
		body = targ[1 : len(targ)-1]
	default:
		base := strings.TrimSuffix(strings.TrimSpace(targ), "[]")
		b, ok := bodies[base]
		if !ok {
			return nil
		}
		body = b
	}
	seen := map[string]bool{}
	var out []string
	add := func(names ...string) {
		for _, n := range names {
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	// ★**位置つきで回します。** 以前は `strings.Index(body, m[0])` で
	// 探し直していたので、同じ `name:` が 2 か所にあると**毎回最初の
	// 一致を見て、同じ内側を何度も展開**していました（実測で欠落項目が
	// 重複した 5 件の原因）。
	for _, loc := range fieldRe.FindAllStringSubmatchIndex(body, -1) {
		add(body[loc[2]:loc[3]])
		// その項目の型が別の interface なら、その中も読む
		rest := body[loc[1]:]
		end := strings.IndexAny(rest, "\n;,")
		if end < 0 {
			end = len(rest)
		}
		inner := strings.TrimSuffix(strings.TrimSpace(rest[:end]), "[]")
		if _, ok := bodies[inner]; ok {
			add(fieldsOf(inner, bodies, depth+1)...)
		}
	}
	return out
}

func typedFrontendCalls(t *testing.T, root string) []typedCall {
	t.Helper()
	var out []typedCall
	err := filepath.Walk(filepath.Join(root, "app"), func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() {
			return nil
		}
		if ext := filepath.Ext(p); ext != ".tsx" && ext != ".ts" {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		// 注記の中の型や項目名を契約と読まない（台帳 P4-22）。
		src := srcscan.Code(b)
		rel := filepath.ToSlash(p)
		if i := strings.Index(rel, "/frontend/"); i >= 0 {
			rel = rel[i+1:]
		}
		bodies := ifaceBodies(src)
		// 型引数（`apiFetch<T>(`）と、キャスト（`... as Promise<T>`）の
		// 両方。**どちらも「画面がこの項目を読む」と書いた契約です。**
		scans := append([]*regexp.Regexp{typedCallRe}, castCallRes...)
		for _, re := range scans {
			// 型引数は (型, パス) の順、キャストは (パス, 型) の順。
			typeFirst := re == typedCallRe
			for _, m := range re.FindAllStringSubmatchIndex(src, -1) {
				a, b := src[m[2]:m[3]], src[m[4]:m[5]]
				targ, path := a, b
				if !typeFirst {
					targ, path = b, a
				}
				f := fieldsOf(strings.TrimSpace(targ), bodies, 0)
				if len(f) == 0 {
					continue
				}
				out = append(out, typedCall{
					path:    path,
					fields:  f,
					viaCast: !typeFirst,
					// ★**相対パスで持ちます。** 台帳に入る文字列なので、
					// 絶対パスだと機械ごとに変わって差分が出ます。
					file: rel,
					line: strings.Count(src[:m[0]], "\n") + 1,
				})
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	return out
}

// ─── サーバ側: ハンドラのファイルが出せる JSON キー ───────────────────

// jsonTagsOfDir は 1 つのパッケージが持つ json タグを集めます。
//
// 結果はパッケージ単位で使い回します（同じ internal パッケージを
// 多くのハンドラが import するため）。
func jsonTagsOfDir(t *testing.T, dir string, cache map[string]map[string]bool) map[string]bool {
	t.Helper()
	if got, ok := cache[dir]; ok {
		return got
	}
	keys := map[string]bool{}
	cache[dir] = keys // 先に入れて、循環 import でも無限に潜らない

	entries, err := os.ReadDir(dir)
	if err != nil {
		// **飛ばしません。** 読めないパッケージを黙って無視すると、
		// その型のキーが丸ごと消え、**画面の全項目が違反として並びます。**
		t.Fatalf("%s を読めません: %v。**走査から消えるので判定が"+
			"成り立ちません**", dir, err)
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") ||
			strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			t.Fatalf("%s を parse できません: %v", p, err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			s, err := strconv.Unquote(lit.Value)
			if err != nil || !strings.Contains(s, `json:"`) {
				return true
			}
			for _, m := range jsonTagRe.FindAllStringSubmatch(s, -1) {
				keys[m[1]] = true
			}
			return true
		})
	}
	return keys
}

// jsonTagRe は `json:"name,omitempty"` から name を取ります。
var jsonTagRe = regexp.MustCompile(`json:"([^",]+)`)

// handlerFileKeys は「型名.メソッド名」→ そのファイルに現れる JSON キー。
func handlerFileKeys(t *testing.T, dir string) (map[string]map[string]bool, int) {
	t.Helper()
	fset := token.NewFileSet()
	// ファイルごとのキー集合と、そのファイルが宣言するメソッド
	fileKeys := map[string]map[string]bool{}
	methodFile := map[string]string{}
	// パッケージごとの json タグ。同じ internal を多くのハンドラが
	// import するので使い回す。
	pkgCache := map[string]map[string]bool{}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		p := filepath.Join(dir, e.Name())
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			// ★**飛ばしません。** 構文を取れないファイルを continue で
			// 落とすと、**その file は走査から消え、中に何が書いてあっても
			// 0 件**になります。キーが空になれば、そのハンドラを使う画面の
			// 全項目が違反として並ぶか、len(ks)==0 で丸ごと対象外になる ——
			// どちらも静かに嘘をつきます。
			t.Fatalf("%s を parse できません: %v。**走査から消えるので "+
				"このゲートは成り立ちません**", p, err)
		}
		keys := map[string]bool{}
		ast.Inspect(f, func(n ast.Node) bool {
			switch v := n.(type) {
			case *ast.BasicLit:
				// gin.H{"x": ...} のキーと、`json:"x"` のタグ
				if v.Kind == token.STRING {
					s, err := strconv.Unquote(v.Value)
					if err != nil {
						return true
					}
					if strings.Contains(s, `json:"`) {
						for _, jm := range regexp.MustCompile(`json:"([^",]+)`).FindAllStringSubmatch(s, -1) {
							keys[jm[1]] = true
						}
						return true
					}
					keys[s] = true
				}
			case *ast.FuncDecl:
				if v.Recv == nil || len(v.Recv.List) == 0 {
					return true
				}
				recv := ""
				switch rt := v.Recv.List[0].Type.(type) {
				case *ast.StarExpr:
					if id, ok := rt.X.(*ast.Ident); ok {
						recv = id.Name
					}
				case *ast.Ident:
					recv = rt.Name
				}
				if recv != "" {
					methodFile[recv+"."+v.Name.Name] = p
				}
			}
			return true
		})
		// ★**import している internal パッケージの json タグも足します。**
		//
		// ハンドラが別パッケージの型を返すと（autoupdate.AgentVersion など）、
		// このファイルだけでは json タグが見えず、**サーバが実際に返して
		// いる項目を「欠落」として報告していました**（実測 2026-10-15）。
		//
		// internal/ 全体を無差別に見ると「どこかに同じ名前があれば返して
		// いることになる」ので、**このファイルが import しているものだけ**
		// にします。import していても返しているとは限らないので過大評価
		// ですが、**見逃しは増えても出た指摘は本物**という方針と同じ向きです。
		// ★**AST の import 宣言を使います。** ファイルを読み直して
		// 正規表現をかけると、311 本 × 再読込で**走行が 16 秒 → 75 秒**に
		// なりました（実測 2026-10-15）。もう parse してあるので要りません。
		for _, imp := range f.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				// parse できたファイルの import が解けないことは無い。
				// 飛ばすと**そのパッケージのキーが丸ごと消えます**。
				t.Fatalf("%s の import %s を解けません: %v",
					p, imp.Path.Value, err)
			}
			const prefix = "github.com/edr-platform/server/internal/"
			if !strings.HasPrefix(path, prefix) {
				continue
			}
			pkgDir := filepath.Join("..", "..", "internal",
				strings.TrimPrefix(path, prefix))
			if _, ok := pkgCache[pkgDir]; !ok {
				if _, statErr := os.Stat(pkgDir); statErr != nil {
					pkgCache[pkgDir] = map[string]bool{}
					continue
				}
			}
			for k := range jsonTagsOfDir(t, pkgDir, pkgCache) {
				keys[k] = true
			}
		}
		fileKeys[p] = keys
	}

	out := map[string]map[string]bool{}
	for method, p := range methodFile {
		out[method] = fileKeys[p]
	}
	return out, len(fileKeys)
}

// opaqueResponders は「`c.JSON(..., 変数)` で handlers の外の型をそのまま
// 返す」メソッドの集合。
//
// ★**このゲートの対象外です。** handlers/ しか見ないので、別パッケージの
// 構造体の json タグは見えません。見えないものを違反と呼ぶと、**直って
// いるものが違反として並びます**（走査が壊れているのに木が壊れて見える、
// という最悪の形）。実測 (2026-10-15): 136 件の報告のうち 21 件がこれ。
//
// **黙って捨てません。** 対象外にした件数は検査がログに出します ——
// 範囲が狭いことが見えなくなるほうが危険だからです。
// unimplementedResponders は「未実装だと表明して 501 を返す」ハンドラです。
//
// DRP（ダークウェブ監視）のように、**作るものがサーバに無い**と決めて
// 501 を返している宛先があります（`drp_handler.go` に経緯と、作り物の
// 「2時間前に認証情報の漏洩を検出、調査中」を撤去した記録があります）。
// そこは画面が読む項目を返さないのが正しいので、**形の食い違いとして
// 並べると直す先の無い行が作業一覧に混ざります。**
//
// 条件は 2 つで、**両方**要ります:
//
//   - 本体に `http.StatusNotImplemented` か `…Unimplemented(c, …)` がある
//   - 本体に `http.StatusOK` が**無い**
//
// 2 つ目が肝です。条件つきで 501 を返しつつ普通に 200 も返す口を
// 除いてしまうと、**本物の食い違いがその陰に隠れます。**
//
// ★実装が入れば 501 が消え、**何もしなくても比較に戻ります。**
// 台帳に恩赦の行を残す必要がありません。
func unimplementedResponders(dir string) (map[string]bool, error) {
	out := map[string]bool{}
	fset := token.NewFileSet()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") ||
			strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, e.Name()), nil, 0)
		if err != nil {
			// ★**飛ばしません。** 落としたファイルのハンドラは
			// 「未実装」に入らず、**見えないまま判定に入ります。**
			return nil, fmt.Errorf("%s を parse できません: %w", e.Name(), err)
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Recv == nil || len(fd.Recv.List) == 0 || fd.Body == nil {
				continue
			}
			recv := ""
			switch rt := fd.Recv.List[0].Type.(type) {
			case *ast.StarExpr:
				if id, ok := rt.X.(*ast.Ident); ok {
					recv = id.Name
				}
			case *ast.Ident:
				recv = rt.Name
			}
			if recv == "" {
				continue
			}
			says501, saysOK := false, false
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.SelectorExpr:
					switch x.Sel.Name {
					case "StatusNotImplemented":
						says501 = true
					case "StatusOK":
						saysOK = true
					}
				case *ast.CallExpr:
					// `drpUnimplemented(c, "監視の一覧")` のような
					// まとめ役。第 1 引数が c であることまで見ます。
					id, ok := x.Fun.(*ast.Ident)
					if !ok || !strings.Contains(strings.ToLower(id.Name), "unimplemented") {
						return true
					}
					if len(x.Args) == 0 {
						return true
					}
					if arg, ok := x.Args[0].(*ast.Ident); ok && arg.Name == "c" {
						says501 = true
					}
				}
				return true
			})
			if says501 && !saysOK {
				out[recv+"."+fd.Name.Name] = true
			}
		}
	}
	return out, nil
}

func opaqueResponders(dir string) (map[string]bool, error) {
	out := map[string]bool{}
	fset := token.NewFileSet()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") ||
			strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, e.Name()), nil, 0)
		if err != nil {
			// ★**飛ばしません**（handlerFileKeys と同じ理由）。
			// ここで落としたファイルのハンドラは「対象外」にならず、
			// **見えないまま判定に入ります。**
			return nil, fmt.Errorf("%s を parse できません: %w", e.Name(), err)
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Recv == nil || len(fd.Recv.List) == 0 || fd.Body == nil {
				continue
			}
			recv := ""
			switch rt := fd.Recv.List[0].Type.(type) {
			case *ast.StarExpr:
				if id, ok := rt.X.(*ast.Ident); ok {
					recv = id.Name
				}
			case *ast.Ident:
				recv = rt.Name
			}
			if recv == "" {
				continue
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || len(call.Args) != 2 {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "JSON" {
					return true
				}
				// 第 2 引数が素の識別子 = その場で組み立てていない
				if _, ok := call.Args[1].(*ast.Ident); ok {
					out[recv+"."+fd.Name.Name] = true
				}
				return true
			})
		}
	}
	return out, nil
}

// handlerKeyOf は gin の Handler 名から「型名.メソッド名」を取る。
//
//	handlers.(*EndpointTagHandler).ListAllTags-fm  →  EndpointTagHandler.ListAllTags
var handlerSymRe = regexp.MustCompile(`\(\*([A-Za-z_]\w*)\)\.([A-Za-z_]\w*)`)

func handlerKeyOf(sym string) string {
	m := handlerSymRe.FindStringSubmatch(sym)
	if m == nil {
		return ""
	}
	return m[1] + "." + m[2]
}
