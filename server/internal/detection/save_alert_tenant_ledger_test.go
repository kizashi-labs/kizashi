package detection

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// SaveAlert に `context.Background()` を渡さないこと。
//
// **これは書式の趣味ではなく、アラートが保存されるかどうかです。**
//
// `cmd/detection` は起動時に `store.WithSystemAccess(ctx)` を張り、
// `store.Connect` の PrepareConn がそれを見て Postgres の `app.tenant_id` に
// `system` を置きます。migration 453 で alerts の RLS から「未設定なら
// 全テナント可」の抜け道を落としたので、名乗らない接続の INSERT は
// SQLSTATE 42501 で拒まれます。`context.Background()` はその名乗りを
// 捨てた ctx なので、**検知はしたのにアラートが残りません。**
//
// 壊れ方が「例外なく、静かに、一部の検知器だけ」なので、気づくのが遅れます。
// 実際、検証環境で 24 時間に 531 件（anomaly 433 / behavioral 60 /
// heuristic 2）が捨てられていたのを、Postgres のログを読むまで誰も
// 見つけられませんでした。画面にはアラートが出ていました —— 別の経路
// （api 側）が生きていたからです。
//
// SIEM 転送や通知の `context.Background()` は対象外です。あちらは DB を
// 触らず、ctx を HTTP のタイムアウトにしか使いません。親のキャンセルで
// 送信が中断されないよう**意図的に**切り離してあります。
func TestSaveAlertNeverTakesBackgroundContext(t *testing.T) {
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	if len(files) == 0 {
		t.Fatal("走査対象が 0 件です。検査が空振りしています")
	}

	checked := 0
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		f, err := parser.ParseFile(fset, path, src, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "SaveAlert" || len(call.Args) == 0 {
				return true
			}
			checked++
			if name := detachedContextName(call.Args[0]); name != "" {
				t.Errorf("%s: SaveAlert に context.%s() を渡しています。"+
					"呼び出し元の ctx を通してください —— この ctx が持つ `system` の名乗りが無いと、"+
					"alerts の RLS (migration 453) が INSERT を 42501 で拒み、アラートは保存されません",
					fset.Position(call.Pos()), name)
			}
			return true
		})
	}

	// **検査が対象を1つも見ていないなら、それは緑ではありません。**
	// 呼び出しの書き方が変わって選択子に当たらなくなったときに、
	// 「違反ゼロ」と「見ていない」が同じ形にならないようにします。
	if checked == 0 {
		t.Fatal("SaveAlert の呼び出しを 1 件も見つけられませんでした。検査が対象を捉えていません")
	}
}

// detachedContextName reports "Background"/"TODO" when the expression is
// context.Background() / context.TODO(), and "" otherwise.
func detachedContextName(arg ast.Expr) string {
	call, ok := arg.(*ast.CallExpr)
	if !ok {
		return ""
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok || pkg.Name != "context" {
		return ""
	}
	if sel.Sel.Name == "Background" || sel.Sel.Name == "TODO" {
		return sel.Sel.Name
	}
	return ""
}
