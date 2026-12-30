package agentcontract

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// **root で動くエージェントは、誰でも書ける /tmp に決め打ちの名前でファイルを書かない。**
//
// macOS の隔離は、pf の設定を /tmp/edr_isolate.conf と /tmp/edr_main_anchor.conf に
// 書いてから pfctl に読ませていた。/tmp は誰でも書けるので、端末の一般ユーザーが
//
//   - 先にそのファイルを作っておく（os.WriteFile は既存ファイルの所有者と権限を
//     変えない）→ 書き込みと pfctl の読み込みの間に中身を `pass all` に差し替え、
//     **隔離を無効にできた**
//   - symlink を置く → root に任意のファイルを上書きさせられた
//
// いまは pfctl へ標準入力（`-f -`）で渡している。ここでは、書き込みの宛先が
// "/tmp/..." の決め打ち（文字列そのもの、または同じファイルの定数・変数）に
// なっている箇所を数え、0 であることを確かめる。
//
// 一時ファイルが要るなら os.CreateTemp（名前が推測できず、O_EXCL で作る）を使うこと。
// パスの照合に使う "/tmp/..." の文字列（除外リストなど）は書き込みではないので数えない。

var writeCalls = map[string]int{ // 関数名 → 宛先の引数の位置
	"WriteFile": 0,
	"Create":    0,
	"OpenFile":  0,
}

func TestAgentNeverWritesToAFixedPathUnderTmp(t *testing.T) {
	var problems []string
	files := 0
	err := filepath.WalkDir(agentRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); name == "vendor" || name == "testdata" || strings.HasPrefix(name, ".") && path != agentRoot {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		files++
		fset := token.NewFileSet()
		f, perr := parser.ParseFile(fset, path, nil, 0)
		if perr != nil {
			return nil // 生成物などで読めないものは他の検査が扱う
		}

		// 同じファイルで "/tmp/..." を値に持つ名前（const / var / :=）を集める。
		tmpNames := map[string]bool{}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.ValueSpec:
				for i, v := range x.Values {
					if isTmpLiteral(v) && i < len(x.Names) {
						tmpNames[x.Names[i].Name] = true
					}
				}
			case *ast.AssignStmt:
				for i, v := range x.Rhs {
					if i >= len(x.Lhs) || !isTmpLiteral(v) {
						continue
					}
					if id, ok := x.Lhs[i].(*ast.Ident); ok {
						tmpNames[id.Name] = true
					}
				}
			}
			return true
		})

		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, ok := sel.X.(*ast.Ident)
			if !ok || pkg.Name != "os" {
				return true
			}
			idx, watched := writeCalls[sel.Sel.Name]
			if !watched || idx >= len(call.Args) {
				return true
			}
			arg := call.Args[idx]
			bad := isTmpLiteral(arg)
			if id, ok := arg.(*ast.Ident); ok && tmpNames[id.Name] {
				bad = true
			}
			if bad {
				rel, _ := filepath.Rel(agentRoot, path)
				problems = append(problems, rel+":"+strconv.Itoa(fset.Position(call.Pos()).Line)+" os."+sel.Sel.Name)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("agent を走査できません: %v", err)
	}
	if files < 100 {
		t.Fatalf("走査できた .go が %d 本だけです。根の指定が壊れており、この検査は何も見ていません", files)
	}
	for _, p := range problems {
		t.Errorf("%s: /tmp の決め打ちのパスへ書いています。端末の一般ユーザーが先に置いたファイルや symlink を"+
			"root が書くことになります。標準入力で渡すか os.CreateTemp を使ってください", p)
	}
}

func isTmpLiteral(e ast.Expr) bool {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return false
	}
	s, err := strconv.Unquote(lit.Value)
	return err == nil && strings.HasPrefix(s, "/tmp/")
}
