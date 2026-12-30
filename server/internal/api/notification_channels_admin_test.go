package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// **通知チャンネルの読み書きは admin 限定でなければなりません。**
//
// `notification_channels.config` には資格情報が平文で入ります。実測
// (2026-09-04、検証EC2) では `TEST-Mail` の `smtp_password` が
// プラットフォームの `ADMIN_PASSWORD` と同じ値で、`ListChannels` は
// config をそのまま返していました。**このルートには `adminMiddleware()`
// が無く、読み取り専用の viewer でも管理者パスワードを取得できました。**
//
// 隣の `/settings` は最初から admin 限定です —— **同じ秘密を扱う経路が
// 2 つあり、片方だけが守られていました。**
//
// ## `router.go` を決め打ちしません
//
// この repo の契約テストは、経路が別 file へ移ると落ちる形を何度か
// 作っています。ここは `internal/api` の Go を全部走査し、**グループの
// 親子を辿って** admin が張られているかを見ます。`routes_noncore.go` へ
// 移しても、`Group` の連鎖が保たれていれば緑のままです。

// 守る対象。**増えたら足してください** —— 名前で挙げているので、
// 新しいハンドラは黙って素通りします。
var channelHandlers = []string{
	"ListChannels", "CreateChannel", "UpdateChannel", "DeleteChannel", "TestChannel",
}

type routerGroups struct {
	parent map[string]string // 変数名 → 親グループの変数名
	// グループ変数名 → そこに `Use(...)` で張られたミドルウェア関数名の集合。
	// **admin 決め打ちにしません** —— 経路ごとに要求する粒度が違い
	// （platformOperatorMiddleware など）、決め打ちにすると新しい
	// ゲートを張った経路が「守られていない」と誤判定されます。
	mw map[string]map[string]bool
	// ハンドラ名 → それを登録したグループ変数名
	registeredOn map[string]string
	// ハンドラ名 → それを登録した**すべての**グループ変数名。
	// registeredOn は最後の 1 つしか持たないので、別名の経路
	// （`/yara` と `/yara-rules`）を突き合わせるにはこちらを使う。
	registeredAll map[string][]string
}

func scanRouterGroups(t *testing.T, handlers []string) routerGroups {
	t.Helper()
	g := routerGroups{
		parent:       map[string]string{},
		mw:           map[string]map[string]bool{},
		registeredOn: map[string]string{},

		registeredAll: map[string][]string{},
	}
	wanted := map[string]bool{}
	for _, h := range handlers {
		wanted[h] = true
	}

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("internal/api を読めません: %v", err)
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, readErr := os.ReadFile(filepath.Clean(name))
		if readErr != nil {
			// **黙って飛ばすと、その file は走査から消えます。**
			t.Fatalf("%s を読めません: %v", name, readErr)
		}
		f, parseErr := parser.ParseFile(fset, name, src, 0)
		if parseErr != nil {
			t.Fatalf("%s を解析できません: %v", name, parseErr)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.AssignStmt:
				// `x := y.Group("...")`
				if len(node.Lhs) != 1 || len(node.Rhs) != 1 {
					return true
				}
				lhs, ok := node.Lhs[0].(*ast.Ident)
				if !ok {
					return true
				}
				call, ok := node.Rhs[0].(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "Group" {
					return true
				}
				if recv, ok := sel.X.(*ast.Ident); ok {
					g.parent[lhs.Name] = recv.Name
				}
			case *ast.CallExpr:
				sel, ok := node.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				recv, ok := sel.X.(*ast.Ident)
				if !ok {
					return true
				}
				// `x.Use(adminMiddleware())`
				if sel.Sel.Name == "Use" {
					for _, arg := range node.Args {
						inner, ok := arg.(*ast.CallExpr)
						if !ok {
							continue
						}
						// `adminMiddleware()` と `apimw.RequireFeature(...)` の
						// 両方を拾う。後者は末尾の名前（RequireFeature）で控える。
						var mwName string
						switch fn := inner.Fun.(type) {
						case *ast.Ident:
							mwName = fn.Name
						case *ast.SelectorExpr:
							mwName = fn.Sel.Name
						default:
							continue
						}
						if g.mw[recv.Name] == nil {
							g.mw[recv.Name] = map[string]bool{}
						}
						g.mw[recv.Name][mwName] = true
					}
					return true
				}
				// `x.GET("/...", s.handlers.settings.ListChannels)`
				switch sel.Sel.Name {
				case "GET", "POST", "PUT", "DELETE", "PATCH":
				default:
					return true
				}
				for _, arg := range node.Args {
					hs, ok := arg.(*ast.SelectorExpr)
					if !ok {
						continue
					}
					// **末尾の名前だけで照合しません。** `List` / `Create` /
					// `Delete` は多くのハンドラが持つ名前で、末尾だけを鍵に
					// すると最後に走査した別のハンドラで上書きされます。
					// セレクタ全体（`s.handlers.Backup.Download`）でも
					// 引けるようにします。
					if full := flattenSelector(hs); full != "" && wanted[full] {
						g.registeredOn[full] = recv.Name
						g.registeredAll[full] = append(g.registeredAll[full], recv.Name)
					}
					if wanted[hs.Sel.Name] {
						g.registeredOn[hs.Sel.Name] = recv.Name
					}
				}
			}
			return true
		})
	}
	return g
}

// flattenSelector は `s.handlers.Backup.Download` のようなセレクタの連鎖を
// 文字列に戻します。途中に呼び出しや添字が挟まる形は空文字を返します。
func flattenSelector(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		prefix := flattenSelector(v.X)
		if prefix == "" {
			return ""
		}
		return prefix + "." + v.Sel.Name
	default:
		return ""
	}
}

// gatedBy — そのグループが、親を辿って `mwName` に守られているか。
//
// **切り出してあるのは、判定を潰す変異を殺せるようにするためです。**
func gatedBy(g routerGroups, group, mwName string) bool {
	seen := map[string]bool{}
	for group != "" && !seen[group] {
		if g.mw[group][mwName] {
			return true
		}
		seen[group] = true
		group = g.parent[group]
	}
	return false
}

// adminGated — そのグループが adminMiddleware() に守られているか。
func adminGated(g routerGroups, group string) bool {
	return gatedBy(g, group, "adminMiddleware")
}

func TestNotificationChannelRoutesAreAdminOnly(t *testing.T) {
	g := scanRouterGroups(t, channelHandlers)

	var missing []string
	for _, h := range channelHandlers {
		group, ok := g.registeredOn[h]
		if !ok {
			t.Errorf("`%s` の登録が見つかりません。**経路が消えたか、"+
				"この走査から外れました** —— 外れると、admin が外れても"+
				"気づけません", h)
			continue
		}
		if !adminGated(g, group) {
			missing = append(missing, h+" ("+group+")")
		}
	}
	sort.Strings(missing)
	for _, m := range missing {
		t.Errorf("%s が admin 限定になっていません。**`config` には資格情報が"+
			"平文で入るので、viewer でも読めてしまいます**", m)
	}
}

// **判定を合成入力で見ます。** 木がいま緑でも、親を辿る判定が働くことは
// ここで確かめられます。
func TestTheAdminGateJudgementFollowsTheParentChain(t *testing.T) {
	g := routerGroups{
		parent: map[string]string{"child": "mid", "mid": "root", "loose": "orphan"},
		mw:     map[string]map[string]bool{"root": {"adminMiddleware": true}},
	}
	if !adminGated(g, "child") {
		t.Error("**親を辿って admin を見つけられていません。** " +
			"グループを1段挟むだけで偽の赤になります")
	}
	if adminGated(g, "loose") {
		t.Error("admin の無い連鎖を守られていると見ています")
	}
	// 環があっても止まること（`x := x.Group(...)` を書ける）。
	cyclic := routerGroups{parent: map[string]string{"a": "b", "b": "a"}, mw: map[string]map[string]bool{}}
	if adminGated(cyclic, "a") {
		t.Error("環のある連鎖を守られていると見ています")
	}
}
