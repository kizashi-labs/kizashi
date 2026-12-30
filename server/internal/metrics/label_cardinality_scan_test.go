package metrics_test

import (
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// **外から決められる値を Prometheus のラベルに入れないこと。**
//
// prometheus の client はラベルの組み合わせごとに系列を作り、
// **一度作った系列を解放しません**。値をリクエスト側が決められるなら、
// そのプロセスのメモリを外から増やせます。
//
// 実測 (2026-10-06): `MetricsMiddleware` が 404 のとき
// `c.Request.URL.Path` を path ラベルに入れていました。この middleware は
// `r.Use` で全体に掛かり認証より前で、レート制限はグループ単位なので
// **404 には何の制限もかかりません**。1 URL あたり約 14 系列
// （counter 1 + histogram は DefBuckets 11 + _sum + _count）。
//
// **引数だけを見ると、この不具合そのものを見逃します。**
//
// 最初に書いた版は `WithLabelValues` の引数だけを見ていました。
// 元のコードを戻す変異をかけたところ、**その版は緑のまま**でした ——
// 実際の形が `path := c.Request.URL.Path` と受けてから
// `WithLabelValues(..., path, ...)` と渡すものだったからです。
//
// なので**関数内の代入を 1 段追います**。禁止された式を受けた変数が
// その関数の中でラベルに渡されたら捕まえます。それ以上追うことは
// しません（関数を跨ぐ形は捕まえられません）。**上限ではなく、
// 振る舞いの側と 2 枚で見る前提です** —— `api/middleware` の
// 系列数テストが、形に関係なく結果を測ります。

// forbidden は、ラベルに渡してはいけない式の形です。
var forbidden = []string{
	"c.Request.URL.Path",
	"r.URL.Path",
	"c.Request.URL.RawQuery",
	"c.Request.UserAgent()",
	"c.Request.RemoteAddr",
	"c.ClientIP()",
	"c.Request.Referer()",
}

// scanRoots は走査する場所です。**`internal/metrics` だけでは足りません** ——
// `WithLabelValues` を呼ぶのは metric を定義した package ではないからです。
var scanRoots = []string{"../../internal", "../../cmd"}

func TestNoRequestControlledMetricLabels(t *testing.T) {
	fset := token.NewFileSet()
	var bad []string

	for _, root := range scanRoots {
		err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			src, readErr := os.ReadFile(filepath.Clean(path))
			if readErr != nil {
				return nil
			}
			f, parseErr := parser.ParseFile(fset, path, src, 0)
			if parseErr != nil {
				// **握りつぶしません。** ここで nil を返すと、その file は走査から
				// 消え、中に何が書いてあっても 0 件になります。
				return parseErr
			}
			// 1 周目: 関数ごとに「禁止された式を受けた変数」を集める。
			tainted := map[*ast.FuncDecl]map[string]string{}
			var funcLit = map[ast.Node]*ast.FuncDecl{}
			_ = funcLit
			for _, d := range f.Decls {
				fd, ok := d.(*ast.FuncDecl)
				if !ok {
					continue
				}
				names := map[string]string{}
				ast.Inspect(fd, func(n ast.Node) bool {
					var lhs, rhs []ast.Expr
					switch a := n.(type) {
					case *ast.AssignStmt:
						lhs, rhs = a.Lhs, a.Rhs
					default:
						return true
					}
					if len(lhs) != len(rhs) {
						return true
					}
					for i := range rhs {
						src := exprText(fset, rhs[i])
						for _, bad := range forbidden {
							if src == bad {
								if id, ok := lhs[i].(*ast.Ident); ok {
									names[id.Name] = bad
								}
							}
						}
					}
					return true
				})
				if len(names) > 0 {
					tainted[fd] = names
				}
			}

			// 2 周目: WithLabelValues の引数を見る。直接でも、上で汚れた変数でも。
			for _, d := range f.Decls {
				fd, ok := d.(*ast.FuncDecl)
				if !ok {
					continue
				}
				ast.Inspect(fd, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					sel, ok := call.Fun.(*ast.SelectorExpr)
					if !ok || sel.Sel.Name != "WithLabelValues" {
						return true
					}
					for _, arg := range call.Args {
						got := exprText(fset, arg)
						for _, b := range forbidden {
							if got == b {
								bad = append(bad, filepath.ToSlash(path)+": "+got)
							}
						}
						if id, ok := arg.(*ast.Ident); ok {
							if src, ok := tainted[fd][id.Name]; ok {
								bad = append(bad,
									filepath.ToSlash(path)+": "+id.Name+" = "+src)
							}
						}
					}
					return true
				})
			}
			return nil
		})
		if err != nil {
			t.Fatalf("走査できません (%s): %v", root, err)
		}
	}

	if len(bad) > 0 {
		t.Fatalf("リクエストが決める値を Prometheus のラベルに渡しています。"+
			"**系列は解放されないので、外からメモリを増やせます**: %v", bad)
	}
}

// exprText は式をソースの見た目どおりの文字列にします。
func exprText(fset *token.FileSet, e ast.Expr) string {
	var sb strings.Builder
	if printer.Fprint(&sb, fset, e) != nil {
		return ""
	}
	return sb.String()
}
