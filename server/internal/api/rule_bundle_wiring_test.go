package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// ハートビートが版を知らせるには、**結線が要る**。
//
// `h.agents.RuleVersions` を埋めないと `advertiseRuleBundleVersion` は
// nil を受けて何もせず、応答から欄が消えます。**誤りではないので
// ログにも出ません** —— 端末は「配布が無い」と受け取り、公開した版は
// どの端末にも届かないまま、画面だけが正常に見えます（台帳 P4-21）。
//
// 出どころは配布の口と**同じ実体**（`h.agentRules`）であること。別に
// 作ると、名乗る版と配る中身がずれます。
func TestHeartbeatRuleVersionsAreWiredToTheDistributionHandler(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "agent_rules_wiring.go", nil, 0)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	var wired bool
	ast.Inspect(f, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
			return true
		}
		lhs, ok := as.Lhs[0].(*ast.SelectorExpr)
		if !ok || lhs.Sel.Name != "RuleVersions" {
			return true
		}
		rhs, ok := as.Rhs[0].(*ast.SelectorExpr)
		if ok && rhs.Sel.Name == "agentRules" {
			wired = true
		} else {
			t.Errorf("RuleVersions に `h.agentRules` 以外を入れています。"+
				"**名乗る版と配る中身がずれます**: %T", as.Rhs[0])
		}
		return true
	})
	if !wired {
		t.Fatal("**`h.agents.RuleVersions = h.agentRules` がありません。** " +
			"ハートビートは版を知らせなくなり、公開した版はどの端末にも届きません " +
			"—— 誤りではないのでログにも出ません（設計 3-3-1）")
	}
}

// 繋ぐ関数があっても、呼ばれなければ同じこと。本流の WireNoncore と、公開版の写しは
// 別のファイルなので、公開版だけが呼び忘れた状態が 2026-12-28 まで続いていた。
func TestWireNoncoreConnectsTheAgentRules(t *testing.T) {
	src, err := srcscan.ReadCode("wire_noncore.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(src, "h.setAgentRules(d.AgentRules)") {
		t.Fatal("WireNoncore が setAgentRules を呼んでいません。署名済みルールの経路が登録されず、" +
			"置き場にルールを置いても端末へ届きません")
	}
}
