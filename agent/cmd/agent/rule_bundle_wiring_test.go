package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

// 端末側の結線が外れたことを留めます。
//
// **外れても誤りになりません** —— コマンドは来るのに誰も処理せず、
// スキャンは署名の無い旧経路へ静かに落ちます。配布したつもりの版は
// どの端末にも入らないまま、画面だけが正常に見えます（台帳 P4-21）。
func TestTheAgentActsOnRulesAvailable(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	var handlesCmd, usesInScan bool
	ast.Inspect(f, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if sel.Sel.Name == "CmdRulesAvailable" {
			handlesCmd = true
		}
		if sel.Sel.Name == "RuleTextForScan" {
			usesInScan = true
		}
		return true
	})
	if !handlesCmd {
		t.Error("**`transport.CmdRulesAvailable` を処理していません。** " +
			"サーバが押した版は、この端末には永久に入りません")
	}
	if !usesInScan {
		t.Error("**スキャンが `RuleTextForScan` を使っていません。** " +
			"検証済みのバンドルを持っていても、署名の無い旧経路で走ります")
	}
}

// 署名の無い旧経路（`GET /agents/:id/yara-rules`）を、**どこからも呼ばない**こと。
//
// 2026-12-07 に畳んだ（台帳 P4-21。サーバは 410 を返す）。呼べば必ず
// 失敗するうえ、「署名の無いルールで走った」結果が戻ってくる道を再び
// 開くことになる。文字列リテラルだけを見る（注記に経路名を書くのは構わない）。
func TestTheUnsignedRulePathIsNotCalled(t *testing.T) {
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	files := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		files++
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if ok && lit.Kind == token.STRING && strings.Contains(lit.Value, "/yara-rules") {
				t.Errorf("**%s が廃止した旧経路を呼んでいます**: %s（%s）",
					name, lit.Value, fset.Position(lit.Pos()))
			}
			return true
		})
	}
	if files == 0 {
		t.Fatal("走査したファイルが 0 本です。**走査が届いていない緑**です")
	}
}
