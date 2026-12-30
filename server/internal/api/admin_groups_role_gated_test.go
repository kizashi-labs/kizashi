package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// **`/admin/*` のグループは、どれも役割で守られていること。**
//
// 画面は `/admin/*` を admin にしか出さない（Sidebar の adminNavGroups）が、API は
// 33 のグループが `viewerReadOnlyMiddleware` だけで、analyst なら自テナントの
// 中で MDM の消去指示・プロファイル配布、ログソース・ゼロトラスト・プレイブック・
// 検疫の変更ができた（台帳 P1-4「残」の 5 番）。
//
// 変数名ではなく、グループを作った文と**同じブロックの後続の文**で `Use` を探す。
// `g` のような名前は何か所でも使われるので、名前で引くと別のグループの
// ミドルウェアを借りて緑になる。
func TestEveryAdminGroupIsRoleGated(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("internal/api を読めません: %v", err)
	}
	fset := token.NewFileSet()
	seen := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Clean(name), nil, 0)
		if err != nil {
			t.Fatalf("%s を解析できません: %v", name, err)
		}
		for _, g := range adminGroupsIn(f) {
			seen++
			if !g.gated {
				t.Errorf("%s:%d `%s := protected.Group(%q)` に adminMiddleware / "+
					"platformOperatorMiddleware がありません。**analyst でも書き込めます**。"+
					"グループを作った直後に `%s.Use(adminMiddleware())` を置いてください"+
					"（子グループより前に。gin は子を作った時点の親のミドルウェアしか写さない）",
					name, fset.Position(g.pos).Line, g.varName, g.path, g.varName)
			}
		}
	}
	// 走査が空振りすると全部が緑に見える。今は 150 を超える。
	if seen < 6 {
		t.Fatalf("`/admin` のグループが %d 個しか見つかりません。**走査が壊れています**", seen)
	}
}

type adminGroup struct {
	varName, path string
	pos           token.Pos
	gated         bool
}

// adminGroupsIn は `x := protected.Group("/admin...")` を探し、同じブロックの
// 後続の文（または Group の追加引数）に役割のミドルウェアがあるかを答える。
func adminGroupsIn(f *ast.File) []adminGroup {
	var out []adminGroup
	ast.Inspect(f, func(n ast.Node) bool {
		b, ok := n.(*ast.BlockStmt)
		if !ok {
			return true
		}
		for i, st := range b.List {
			as, ok := st.(*ast.AssignStmt)
			if !ok || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
				continue
			}
			call, ok := as.Rhs[0].(*ast.CallExpr)
			if !ok || len(call.Args) < 1 {
				continue
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Group" {
				continue
			}
			if recv, ok := sel.X.(*ast.Ident); !ok || recv.Name != "protected" {
				continue
			}
			lit, ok := call.Args[0].(*ast.BasicLit)
			if !ok {
				continue
			}
			path, err := strconv.Unquote(lit.Value)
			if err != nil || !strings.HasPrefix(path, "/admin") {
				continue
			}
			lhs, ok := as.Lhs[0].(*ast.Ident)
			if !ok {
				continue
			}
			g := adminGroup{varName: lhs.Name, path: path, pos: as.Pos()}
			g.gated = callsRoleMiddleware(call.Args[1:])
			for _, next := range b.List[i+1:] {
				es, ok := next.(*ast.ExprStmt)
				if !ok {
					continue
				}
				use, ok := es.X.(*ast.CallExpr)
				if !ok {
					continue
				}
				s, ok := use.Fun.(*ast.SelectorExpr)
				if !ok || s.Sel.Name != "Use" {
					continue
				}
				if id, ok := s.X.(*ast.Ident); ok && id.Name == g.varName && callsRoleMiddleware(use.Args) {
					g.gated = true
				}
			}
			out = append(out, g)
		}
		return true
	})
	return out
}

func callsRoleMiddleware(args []ast.Expr) bool {
	for _, a := range args {
		c, ok := a.(*ast.CallExpr)
		if !ok {
			continue
		}
		if id, ok := c.Fun.(*ast.Ident); ok &&
			(id.Name == "adminMiddleware" || id.Name == "platformOperatorMiddleware") {
			return true
		}
	}
	return false
}

// **判定を合成入力で見る。** 木がいま緑でも、判定が働くことは別に確かめる。
func TestAdminGroupScanCatchesAnUngatedGroup(t *testing.T) {
	src := `package x
func r() {
	g := protected.Group("/admin/a")
	g.Use(apimw.RequireFeature(l, f))
	g.GET("", h)
	{
		g := protected.Group("/admin/b")
		g.Use(adminMiddleware())
	}
	h := protected.Group("/admin/c", platformOperatorMiddleware())
	other := protected.Group("/alerts")
}`
	f, err := parser.ParseFile(token.NewFileSet(), "x.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, g := range adminGroupsIn(f) {
		got[g.path] = g.gated
	}
	want := map[string]bool{"/admin/a": false, "/admin/b": true, "/admin/c": true}
	if len(got) != len(want) {
		t.Fatalf("見つかったグループ = %v, want %v", got, want)
	}
	for p, w := range want {
		if got[p] != w {
			t.Errorf("%s: gated = %v, want %v", p, got[p], w)
		}
	}
}

// 監査ログの書き出しはグループではなく protected に直接載っているので、上の走査に
// 入らない。/audit（一覧）と同じく admin だけであることをここで見る（台帳 P1-4 残 4:
// 以前は viewer を含む全員が書き出せた）。
func TestAuditExportIsAdminOnly(t *testing.T) {
	t.Skip("公開版に監査ログの書き出しの経路は無い")
	src := allNonTestSources(t)
	if !strings.Contains(src, `protected.GET("/audit-logs/export", adminMiddleware(), s.handlers.AuditExport.Export)`) {
		t.Error("/audit-logs/export に adminMiddleware がありません。**viewer でも監査ログを書き出せます**")
	}
}
