package srcscan

import (
	"errors"
	"go/ast"
	"go/token"
	"go/types"
	"strings"
)

// 「注記で満たせる照合」を**値の由来**で数える部品です（台帳 P4-22）。
//
// 以前の数え方は、`if !strings.Contains(<名前>, …)` の <名前> が
// `string(b)` / `body` / `src` / `content` / `code` のどれかかどうかだけを見て
// いました。**名前は由来を言いません**。そのせいで 2 方向に外れていました:
//
//	数え過ぎ   `body := w.Body.String()`（HTTP 応答）や、関数が組んだメール本文まで
//	           数えていた。2026-12-08 の粗い分類で 155 件中 54 件
//	数え損ね   `src := routeRegistrationSources(t)` のように**ヘルパから受けた**名前は、
//	           ヘルパの中で srcscan を通しても数えたまま（移設しても減らない）。
//	           逆に、5 つ以外の名前（`fn` / `text` / `line` …）なら、生のファイルを
//	           見ていても数えなかった
//
// ここでは構文木で、照合の対象が**リポジトリのファイルの生の中身から来たか**を
// 辿ります。
//
//	生（数える）         os.ReadFile / os.Open / ioutil.ReadFile / fs.ReadFile の結果と、
//	                     それを材料にした値（変換・連結・切り出し・添字・フィールド・
//	                     range の要素・append・Builder への書き込み・関数の引数と戻り値）
//	注記なし（数えない） srcscan.* の結果。**ここで由来が切れる**
//	構文木（数えない）   go/parser の結果。構文木を印字した文字列に注記は乗らない
//	一時ファイル（数えない） パスが t.TempDir() / os.MkdirTemp / os.CreateTemp から
//	                     来たものを読んだ結果。試験が自分で書いた出力で、ソースではない
//	                     （`.env` の注記が保たれることを見る試験もある）
//	それ以外             由来が分からない。数えない（HTTP 応答・関数が組んだ文字列など）
//
// ★**ヘルパは名前の一覧で持たない。** 同じパッケージの試験ファイルにある関数を
// 全部見て、関数ごとに「戻り値に何が流れるか」を**要約**します。要約は
// 「本体が自分で読んだ生」と「どの引数がそのまま流れるか」の 2 つです。
// 呼ぶ側では、流れる引数の由来をその呼び出しの実引数から取ります。
//
// ★**要約にしたのは、素通しのヘルパで数え過ぎたからです。** 最初は「どこかの
// 呼び出しで生を受けたら、戻り値は常に生」としていたので、`funcBody(src, name)`
// が 1 か所で生を受け取っただけで、srcscan を通した値を渡している別の試験まで
// 9 件数えていました（periodic_alert_recreation_test.go。実測 2026-12-08）。
//
// ★**流れは見ない（flow-insensitive）。** 1 つの変数に生と注記なしの両方を
// 代入していれば生として扱う —— 数え過ぎの側に倒す。
//
// ★識別子と宣言の対応は go/types で取ります（`ast.Object` は deprecated）。
// import は解決しません（失敗させる）。型が分からなくても、局所の変数・関数・
// 引数と、`pkg.Name` の pkg がパッケージであることは分かります。

type label uint64

const (
	lRaw     label = 1 << 0 // リポジトリのファイルの生の中身
	lTemp    label = 1 << 1 // 一時ディレクトリ（のパス）
	maxParam       = 48     // 要約で区別する引数の数
)

// paramBit は「i 番目の引数の由来がそのまま流れる」の印です。
func paramBit(i int) label {
	if i >= maxParam {
		i = maxParam - 1
	}
	return 1 << (8 + uint(i))
}

// originAnalysis は 1 つのパッケージの試験ファイルを解析します。
type originAnalysis struct {
	info     *types.Info
	funcs    map[types.Object]*ast.FuncDecl // パッケージ直下の関数（メソッドは除く）
	params   map[types.Object][]types.Object
	objs     map[types.Object]label          // 変数の由来（引数の印を含む）
	rets     map[types.Object]map[int]label  // 関数の戻り値の要約
	paramRaw map[types.Object]map[int]bool   // どこかの呼び出しで生を受ける引数
	results  map[types.Object][]types.Object // 戻り値の欄（名前つきなら変数。数は戻り値の数）
	lits     map[*ast.FuncLit]types.Object   // 変数に束ねた関数リテラル → その変数
	outer    map[types.Object]types.Object   // 束ねたリテラル → それを囲む関数
	base     map[types.Object]int            // 引数の印の始まり（入れ子のリテラルは外側と重ねない）
	changed  bool
}

// rawSources は、呼べば**ファイルの中身**が返る関数です。
var rawSources = map[string]bool{
	"os.ReadFile":     true,
	"os.Open":         true,
	"ioutil.ReadFile": true,
	"fs.ReadFile":     true,
}

// tempSources は、一時ディレクトリ（ファイル）を作る関数です。
var tempSources = map[string]bool{
	"os.MkdirTemp":    true,
	"os.CreateTemp":   true,
	"ioutil.TempDir":  true,
	"ioutil.TempFile": true,
}

// failImporter は import を全部失敗させます。go/types は偽のパッケージを置いて
// 型検査を続けるので、局所の対応（Defs / Uses）は取れます。
type failImporter struct{}

func (failImporter) Import(string) (*types.Package, error) {
	return nil, errors.New("import は解決しない")
}

func newOriginAnalysis(fset *token.FileSet, files []*ast.File) *originAnalysis {
	a := &originAnalysis{
		info: &types.Info{
			Defs: map[*ast.Ident]types.Object{},
			Uses: map[*ast.Ident]types.Object{},
		},
		funcs:    map[types.Object]*ast.FuncDecl{},
		params:   map[types.Object][]types.Object{},
		objs:     map[types.Object]label{},
		rets:     map[types.Object]map[int]label{},
		paramRaw: map[types.Object]map[int]bool{},
		results:  map[types.Object][]types.Object{},
		lits:     map[*ast.FuncLit]types.Object{},
		outer:    map[types.Object]types.Object{},
		base:     map[types.Object]int{},
	}
	conf := types.Config{Importer: failImporter{}, Error: func(error) {}}
	pkgName := "p"
	if len(files) > 0 {
		pkgName = files[0].Name.Name
	}
	// 型の誤り（import できない等）は想定どおり。Info が埋まれば足りる。
	_, _ = conf.Check(pkgName, fset, files, a.info)

	for _, f := range files {
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			var ps []types.Object
			for _, fld := range fd.Type.Params.List {
				if len(fld.Names) == 0 {
					ps = append(ps, nil)
					continue
				}
				for _, n := range fld.Names {
					ps = append(ps, a.info.Defs[n])
				}
			}
			// 引数は「呼ぶ側の実引数がそのまま流れる」印から始める
			for i, p := range ps {
				if p != nil {
					a.objs[p] = paramBit(i)
				}
			}
			if fd.Recv != nil {
				continue
			}
			obj := a.info.Defs[fd.Name]
			if obj == nil {
				continue
			}
			a.funcs[obj] = fd
			a.params[obj] = ps
			// 名前つきの戻り値。裸の `return` はこれらの値を返す（#2340 のレビュー指摘）
			if fd.Type.Results != nil {
				var rs []types.Object
				for _, fld := range fd.Type.Results.List {
					if len(fld.Names) == 0 {
						rs = append(rs, nil)
						continue
					}
					for _, n := range fld.Names {
						rs = append(rs, a.info.Defs[n])
					}
				}
				a.results[obj] = rs
			}
		}
	}
	// `read := func() string { … }` のように変数に束ねた関数リテラルも、
	// 関数と同じく要約を持たせる。持たせないと `body := read()` で由来が
	// 切れる（#2340 のレビュー指摘）。
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			var lhs, rhs []ast.Expr
			switch v := n.(type) {
			case *ast.AssignStmt:
				lhs, rhs = v.Lhs, v.Rhs
			case *ast.ValueSpec:
				for _, id := range v.Names {
					lhs = append(lhs, id)
				}
				rhs = v.Values
			default:
				return true
			}
			if len(lhs) != len(rhs) {
				return true
			}
			for i, r := range rhs {
				lit, ok := ast.Unparen(r).(*ast.FuncLit)
				if !ok {
					continue
				}
				id, ok := ast.Unparen(lhs[i]).(*ast.Ident)
				if !ok {
					continue
				}
				obj := a.objOf(id)
				if obj == nil {
					continue
				}
				a.registerFunc(obj, nil, lit.Type)
				a.lits[lit] = obj
			}
			return true
		})
	}
	a.assignBases(files)
	// 不動点まで回す。印は増えるだけなので必ず止まる。
	for range 64 {
		a.changed = false
		for _, f := range files {
			a.propagate(f)
		}
		if !a.changed {
			break
		}
	}
	return a
}

func (a *originAnalysis) objOf(id *ast.Ident) types.Object {
	if o := a.info.Uses[id]; o != nil {
		return o
	}
	return a.info.Defs[id]
}

func (a *originAnalysis) markObj(o types.Object, l label) {
	if o == nil || l == 0 {
		return
	}
	if _, isPkg := o.(*types.PkgName); isPkg {
		return
	}
	if a.objs[o]|l != a.objs[o] {
		a.objs[o] |= l
		a.changed = true
	}
}

// markExpr は代入先に由来を付けます。`texts["x"] = string(b)` や `s.body = …`・
// `*p = …` のように入れ物の中へ書いたときは、**入れ物そのものに付ける** ——
// 読む側（label）が `texts["x"]`・`s.body`・`*p` を入れ物の由来で読むので、
// 書く側も同じ所に付けないと、入れ物を経由した生の照合が数えから漏れる
// （#2340 のレビュー指摘。旧い名前の数え方では、受けた `body` を数えていた）。
func (a *originAnalysis) markExpr(e ast.Expr, l label) {
	switch v := ast.Unparen(e).(type) {
	case *ast.Ident:
		a.markObj(a.objOf(v), l)
	case *ast.IndexExpr:
		a.markExpr(v.X, l)
	case *ast.SelectorExpr:
		a.markExpr(v.X, l)
	case *ast.StarExpr:
		a.markExpr(v.X, l)
	}
}

// registerFunc は、関数（宣言またはリテラル）の引数と戻り値の欄を登録します。
func (a *originAnalysis) registerFunc(obj types.Object, fd *ast.FuncDecl, ft *ast.FuncType) {
	var ps []types.Object
	for _, fld := range ft.Params.List {
		if len(fld.Names) == 0 {
			ps = append(ps, nil)
			continue
		}
		for _, n := range fld.Names {
			ps = append(ps, a.info.Defs[n])
		}
	}
	for i, p := range ps {
		if p != nil {
			a.objs[p] = paramBit(i)
		}
	}
	a.funcs[obj] = fd
	a.params[obj] = ps
	if ft.Results != nil {
		var rs []types.Object
		for _, fld := range ft.Results.List {
			if len(fld.Names) == 0 {
				rs = append(rs, nil)
				continue
			}
			for _, n := range fld.Names {
				rs = append(rs, a.info.Defs[n])
			}
		}
		a.results[obj] = rs
	}
}

// pbit は、関数 fn の i 番目の引数の印です。
func (a *originAnalysis) pbit(fn types.Object, i int) label {
	return paramBit(a.base[fn] + i)
}

// assignBases は、束ねたリテラルの引数の印を、囲む関数の引数の印の後ろへずらします。
//
// 印に「どの関数の引数か」が入っていないと、リテラル自身の引数と、捕まえた外側の
// 引数が同じ印になる。`checkIt := func(clean string) {…}` の clean を外側の
// `check(body string)` の body と取り違え、srcscan を通した照合まで数えた
// （#2340 のレビュー指摘。c609ca0d3 で外側を辿るようにして入った数え過ぎ）。
func (a *originAnalysis) assignBases(files []*ast.File) {
	var walk func(n ast.Node, base, n0 int)
	walk = func(root ast.Node, base, n0 int) {
		ast.Inspect(root, func(n ast.Node) bool {
			lit, ok := n.(*ast.FuncLit)
			if !ok || n == root {
				return true
			}
			if lo, named := a.lits[lit]; named {
				b := base + n0
				a.base[lo] = b
				for i, p := range a.params[lo] {
					if p != nil {
						a.objs[p] = paramBit(b + i)
					}
				}
				walk(lit, b, len(a.params[lo]))
				return false
			}
			return true
		})
	}
	for _, f := range files {
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Body != nil {
				walk(fd.Body, 0, fd.Type.Params.NumFields())
			}
		}
	}
}

func (a *originAnalysis) markRet(fn types.Object, i int, l label) {
	if l == 0 {
		return
	}
	if a.rets[fn] == nil {
		a.rets[fn] = map[int]label{}
	}
	if a.rets[fn][i]|l != a.rets[fn][i] {
		a.rets[fn][i] |= l
		a.changed = true
	}
}

func (a *originAnalysis) markParamRaw(fn types.Object, i int) {
	if a.paramRaw[fn] == nil {
		a.paramRaw[fn] = map[int]bool{}
	}
	if !a.paramRaw[fn][i] {
		a.paramRaw[fn][i] = true
		a.changed = true
	}
}

// localFunc は、呼び出し先が同じパッケージの関数ならその宣言を返します。
func (a *originAnalysis) localFunc(call *ast.CallExpr) types.Object {
	id, ok := ast.Unparen(call.Fun).(*ast.Ident)
	if !ok {
		return nil
	}
	o := a.objOf(id)
	if _, known := a.funcs[o]; !known {
		return nil
	}
	return o
}

// pkgCall は `pkg.Name(...)` の形（pkg が import したパッケージ）なら
// "pkg.Name" を返します。
func (a *originAnalysis) pkgCall(call *ast.CallExpr) string {
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return ""
	}
	if _, isPkg := a.objOf(id).(*types.PkgName); !isPkg {
		return ""
	}
	return id.Name + "." + sel.Sel.Name
}

// argIndex は、引数 i に対応する実引数を返します（可変長は残りを全部）。
func argsFor(call *ast.CallExpr, i, nParams int) []ast.Expr {
	if nParams > 0 && i == nParams-1 && len(call.Args) > i {
		return call.Args[i:]
	}
	if i < len(call.Args) {
		return call.Args[i : i+1]
	}
	return nil
}

// subst は関数の要約に、この呼び出しの実引数の由来を当てはめます。
func (a *originAnalysis) subst(fn types.Object, summary label, call *ast.CallExpr) label {
	// 落とすのは呼ばれた関数自身の引数の印だけ。捕まえた外側の引数の印は、
	// 呼ぶ側（外側の関数の中）でそのまま意味を持つので残す。
	n := len(a.params[fn])
	out := summary
	for i := range n {
		out &^= a.pbit(fn, i)
	}
	for i := range n {
		if summary&a.pbit(fn, i) == 0 {
			continue
		}
		for _, arg := range argsFor(call, i, n) {
			out |= a.label(arg)
		}
	}
	return out
}

// callLabel は、呼び出しの i 番目の結果の由来を返します。
func (a *originAnalysis) callLabel(call *ast.CallExpr, i int) label {
	if fn := a.localFunc(call); fn != nil {
		return a.subst(fn, a.rets[fn][i], call)
	}
	p := a.pkgCall(call)
	switch {
	case strings.HasPrefix(p, "srcscan."):
		return 0 // ここで由来が切れる（注記を落とした中身）
	case strings.HasPrefix(p, "parser."):
		return 0 // 構文木。印字しても注記は乗らない
	case rawSources[p]:
		if i != 0 || len(call.Args) == 0 || a.label(call.Args[0])&lTemp != 0 {
			return 0 // 一時ファイルの中身は試験が書いた出力。ソースではない
		}
		return lRaw
	case tempSources[p]:
		return lTemp
	}
	var l label
	if sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok && p == "" {
		if sel.Sel.Name == "TempDir" { // t.TempDir() / b.TempDir()
			return lTemp
		}
		// メソッド（x.String() / sb.path(…)）は受け手の由来を引き継ぐ
		l |= a.label(sel.X)
	}
	// 変換（string(b) / []byte(s)）・組み込み（append）・標準の文字列操作は、
	// 材料の由来を引き継ぐ。
	for _, arg := range call.Args {
		l |= a.label(arg)
	}
	return l
}

// label は、式の値の由来を返します（引数の印を含む）。
func (a *originAnalysis) label(e ast.Expr) label {
	switch v := e.(type) {
	case *ast.Ident:
		return a.objs[a.objOf(v)]
	case *ast.ParenExpr:
		return a.label(v.X)
	case *ast.StarExpr:
		return a.label(v.X)
	case *ast.UnaryExpr:
		return a.label(v.X)
	case *ast.SelectorExpr:
		return a.label(v.X)
	case *ast.IndexExpr:
		return a.label(v.X)
	case *ast.SliceExpr:
		return a.label(v.X)
	case *ast.TypeAssertExpr:
		return a.label(v.X)
	case *ast.BinaryExpr:
		if v.Op == token.ADD {
			return a.label(v.X) | a.label(v.Y)
		}
		return 0
	case *ast.CompositeLit:
		var l label
		for _, el := range v.Elts {
			l |= a.label(el)
		}
		return l
	case *ast.KeyValueExpr:
		return a.label(v.Value)
	case *ast.CallExpr:
		return a.callLabel(v, 0)
	}
	return 0
}

// rawIn は、関数 fn の中で式が生になりうるかを返します。引数の印は、
// **どこかの呼び出しで生を受ける引数なら**生として扱います。
func (a *originAnalysis) rawIn(e ast.Expr, fn types.Object) bool {
	l := a.label(e)
	if l&lRaw != 0 {
		return true
	}
	// 束ねたリテラルの中では、捕まえた外側の関数の引数の印も残っている。
	// リテラル自身の引数だけで読むと、外側の `check(body string)` の body を
	// 捕まえた照合が 0 件になる（#2340 のレビュー指摘。0a49c66e0 で入れた退行）。
	for f, seen := fn, 0; f != nil && seen < 16; f, seen = a.outer[f], seen+1 {
		for i := range a.params[f] {
			if l&a.pbit(f, i) != 0 && a.paramRaw[f][i] {
				return true
			}
		}
	}
	return false
}

// walkFuncs は、パッケージ直下の関数（とメソッド）の本体を、囲む関数つきで回します。
// 関数リテラルの中は、囲む関数の続きとして扱います（捕まえた変数の印が同じなので）。
func (a *originAnalysis) walkFuncs(f *ast.File, visit func(fn types.Object, inLit bool, n ast.Node) bool) {
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			continue
		}
		var obj types.Object
		if fd.Recv == nil {
			obj = a.info.Defs[fd.Name]
		}
		depth := 0
		cur := obj
		var inner func(n ast.Node) bool
		inner = func(n ast.Node) bool {
			if lit, ok := n.(*ast.FuncLit); ok {
				if lo, named := a.lits[lit]; named {
					// 変数に束ねたリテラルは、それ自身の関数として回す
					// （return はその変数の要約へ入る）
					saveCur, saveDepth := cur, depth
					if saveCur != nil && saveCur != lo {
						a.outer[lo] = saveCur
					}
					cur, depth = lo, 0
					ast.Inspect(lit.Body, inner)
					cur, depth = saveCur, saveDepth
					return false
				}
				depth++
				ast.Inspect(lit.Body, inner)
				depth--
				return false
			}
			return visit(cur, depth > 0, n)
		}
		ast.Inspect(fd.Body, inner)
	}
}

// propagate は 1 ファイルを 1 周して、由来の印を広げます。
func (a *originAnalysis) propagate(f *ast.File) {
	// パッケージ直下の `var b, _ = os.ReadFile(…)` も由来の源になる。関数の本体
	// だけを回すと、読み込みをパッケージ変数に置いただけで数えから外れる
	// （#2340 のレビュー指摘）。
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.VAR {
			continue
		}
		for _, s := range gd.Specs {
			if vs, ok := s.(*ast.ValueSpec); ok && len(vs.Values) > 0 {
				lhs := make([]ast.Expr, len(vs.Names))
				for i, n := range vs.Names {
					lhs[i] = n
				}
				a.assign(lhs, vs.Values)
			}
		}
	}
	a.walkFuncs(f, func(fn types.Object, inLit bool, n ast.Node) bool {
		switch v := n.(type) {
		case *ast.ReturnStmt:
			// 関数リテラルの return は外側の関数の戻り値ではない
			if fn == nil || inLit {
				break
			}
			if len(v.Results) == 0 {
				// 裸の return: 名前つきの戻り値の由来を返す
				for i, r := range a.results[fn] {
					if r != nil {
						a.markRet(fn, i, a.objs[r])
					}
				}
				break
			}
			if len(v.Results) == 1 {
				// `return f()` で f が複数を返す形
				if call, ok := v.Results[0].(*ast.CallExpr); ok {
					// 戻り値の数は宣言から取る。要約の map は印の無い欄を持たないので、
					// 数にならない（#2340 のレビュー指摘）
					if callee := a.localFunc(call); callee != nil && len(a.results[callee]) > 1 {
						for i, l := range a.rets[callee] {
							a.markRet(fn, i, a.subst(callee, l, call))
						}
						break
					}
				}
			}
			for i, r := range v.Results {
				a.markRet(fn, i, a.label(r))
			}
		case *ast.AssignStmt:
			a.assign(v.Lhs, v.Rhs)
		case *ast.ValueSpec:
			lhs := make([]ast.Expr, len(v.Names))
			for i, n := range v.Names {
				lhs[i] = n
			}
			a.assign(lhs, v.Values)
		case *ast.RangeStmt:
			if v.Value != nil {
				a.markExpr(v.Value, a.label(v.X))
			}
		case *ast.CallExpr:
			// どこかの呼び出しで生を受ける引数を覚える（その関数の中の照合を数えるため）
			if callee := a.localFunc(v); callee != nil {
				n := len(a.params[callee])
				for i := range n {
					for _, arg := range argsFor(v, i, n) {
						if a.rawIn(arg, fn) {
							a.markParamRaw(callee, i)
						}
					}
				}
			}
			// `b.Write(src)` / `b.WriteString(s)` —— 受け手に入る
			if sel, ok := ast.Unparen(v.Fun).(*ast.SelectorExpr); ok && a.pkgCall(v) == "" {
				for _, arg := range v.Args {
					a.markExpr(sel.X, a.label(arg)&^lTemp)
				}
			}
		}
		return true
	})
}

func (a *originAnalysis) assign(lhs, rhs []ast.Expr) {
	if len(rhs) == 1 && len(lhs) > 1 {
		call, isCall := ast.Unparen(rhs[0]).(*ast.CallExpr)
		for i, l := range lhs {
			if isCall {
				a.markExpr(l, a.callLabel(call, i))
			} else if i == 0 { // `v, ok := x.(T)` / `v, ok := m[k]`
				a.markExpr(l, a.label(rhs[0]))
			}
		}
		return
	}
	for i, l := range lhs {
		if i < len(rhs) {
			a.markExpr(l, a.label(rhs[i]))
		}
	}
}

// unsafeGates は、`if` の条件にある `!strings.Contains(<生>, …)` の行を返します。
// **1 つの if につき 1 件**（`!A && !B` を 2 件にしない）。
func (a *originAnalysis) unsafeGates(fset *token.FileSet, f *ast.File) []int {
	var lines []int
	a.walkFuncs(f, func(fn types.Object, _ bool, n ast.Node) bool {
		ifs, ok := n.(*ast.IfStmt)
		if !ok {
			return true
		}
		hit := false
		ast.Inspect(ifs.Cond, func(m ast.Node) bool {
			if _, lit := m.(*ast.FuncLit); lit {
				return false
			}
			u, ok := m.(*ast.UnaryExpr)
			if !ok || u.Op != token.NOT {
				return true
			}
			call, ok := ast.Unparen(u.X).(*ast.CallExpr)
			if !ok || a.pkgCall(call) != "strings.Contains" || len(call.Args) != 2 {
				return true
			}
			if a.rawIn(call.Args[0], fn) {
				hit = true
			}
			return true
		})
		if hit {
			lines = append(lines, fset.Position(ifs.Pos()).Line)
		}
		return true
	})
	return lines
}
