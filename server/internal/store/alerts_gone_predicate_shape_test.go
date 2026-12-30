package store

import (
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// **退役端末を除く述語が、一覧・件数・集計の全部に効いていること。**
//
// ★**DB 無しでも落ちる形で書く。** 挙動は
// `alerts_exclude_gone_agents_test.go` が実 DB で測るが、あれは
// `TEST_DATABASE_URL` が無いと skip する。CI の integration は
// `./internal/detection/...` と `./internal/scheduler/...` だけを対象に
// しているので、**CI では「検査していない」状態**になる。
// 「DB 無しで skip する検査は緑ではない」（CLAUDE.md）。
func TestGoneAgentPredicateIsWiredIntoEveryAlertReader(t *testing.T) {
	code, err := srcscan.ReadCode("alerts.go")
	if err != nil {
		t.Fatalf("alerts.go を読めません: %v", err)
	}

	// ① 一覧と件数は `buildAlertWhere` を共有するので、そこに置くこと。
	//
	// `ListAlerts` は**一覧と件数で別の FROM を書く**（一覧は
	// `LEFT JOIN agents`、件数は `FROM alerts al` だけ）。片方にだけ足すと
	// 「一覧 9 件・件数 11 件」になり、どちらが壊れているか画面から分からない。
	where := funcBodyOf(code, "func buildAlertWhere")
	if where == "" {
		t.Fatal("buildAlertWhere がありません")
	}
	if !strings.Contains(where, "agentstatus.AlertNotOfGoneAgentSQL") {
		t.Error("`buildAlertWhere` が `agentstatus.AlertNotOfGoneAgentSQL` を足していません。" +
			"**退役端末のアラートが一覧と件数に出続けます**（実測 2026-11-20: 11,463 件）")
	}

	// ② 集計（AlertStats）は `buildAlertWhere` を通らないので、別に足すこと。
	//
	// 文は定数 `alertStatsQuery` に切り出してある（計画の試験
	// alert_stats_plan_test.go が同じ文を EXPLAIN するため。台帳 P4-39 ③）。
	// 関数がその定数を流していることと、定数の中身の両方を見る。
	statsFn := funcBodyOf(code, "func (s *AlertStore) AlertStats")
	if statsFn == "" {
		t.Fatal("AlertStats がありません")
	}
	if !strings.Contains(statsFn, "alertStatsQuery") {
		t.Error("`AlertStats` が `alertStatsQuery` を流していません。" +
			"**下の検査と計画の試験は、流していない文を見ていることになります**")
	}
	stats := constDeclOf(code, "alertStatsQuery")
	if stats == "" {
		t.Fatal("alertStatsQuery がありません")
	}
	if !strings.Contains(stats, "agentstatus.AlertNotOfGoneAgentSQL") {
		t.Error("`AlertStats` が `agentstatus.AlertNotOfGoneAgentSQL` を足していません。" +
			"**一覧からは消えても、KPI の『未対応』は退役端末のぶんだけ膨らみます**")
	}
	// 述語は `al` という別名を前提にしている。`FROM alerts` のままだと動かない。
	if !strings.Contains(stats, "FROM alerts al") {
		t.Error("`AlertStats` が `alerts` を `al` と名付けていません。" +
			"**述語が参照する別名と合いません**")
	}

	// ③ ★`NotGoneSQL` を alerts のクエリに使わないこと。
	//
	// あれは `FROM agents` 用で**裸の `status`** を書く。`alerts` を読む
	// クエリに足すと `alerts.status` を指してしまい、**「解決済みの警報を除く」
	// という別の意味になる**（静かに誤る）。
	for _, fn := range []string{where, stats} {
		if strings.Contains(fn, "agentstatus.NotGoneSQL") {
			t.Error("alerts を読むクエリに `agentstatus.NotGoneSQL` を使っています。" +
				"**裸の `status` は `alerts.status` を指すので、意味が変わります**")
		}
	}
}

// **述語そのものの形。** 3 つの性質があり、どれも外せない。
func TestGoneAgentPredicateShape(t *testing.T) {
	code, err := srcscan.ReadCode("../agentstatus/agentstatus.go")
	if err != nil {
		t.Fatalf("agentstatus.go を読めません: %v", err)
	}
	i := strings.Index(code, "const AlertNotOfGoneAgentSQL")
	if i < 0 {
		t.Fatal("AlertNotOfGoneAgentSQL がありません")
	}
	pred := code[i:]
	if j := strings.Index(pred, "\n\n"); j > 0 {
		pred = pred[:j]
	}

	// ① JOIN に依存しない形（件数のクエリは JOIN しない）。
	if !strings.Contains(pred, "NOT EXISTS") {
		t.Error("述語が `NOT EXISTS` 形ではありません。" +
			"**`ag.status` を参照すると、JOIN しない件数のクエリが壊れます**")
	}
	// ② 退役の語彙は 1 か所から取る（綴りを手書きしない）。
	if !strings.Contains(pred, "GoneSQL") {
		t.Error("述語が `GoneSQL` を使っていません。" +
			"**綴りを手書きすると、語彙に値が増えたときに追随しません**")
	}
	// ③ ★`alerts` 側の別名は `al`。述語を使う側がこれに合わせる。
	if !strings.Contains(pred, "al.agent_id") {
		t.Error("述語が `al.agent_id` を参照していません")
	}
}

// funcBodyOf — その関数宣言から次の行頭 `}` までを返す（走査用の粗い切り出し）。
func funcBodyOf(code, decl string) string {
	i := strings.Index(code, decl)
	if i < 0 {
		return ""
	}
	rest := code[i:]
	nl := string([]byte{10})
	if j := strings.Index(rest, nl+"}"); j > 0 {
		return rest[:j]
	}
	return rest
}

// constDeclOf は `const <name> =` から、次の宣言（func / type / const / var）の
// 手前までを返す。srcscan.ReadCode を通した後の本文に使う（注記は消えている）。
func constDeclOf(code, name string) string {
	start := strings.Index(code, "const "+name+" =")
	if start < 0 {
		return ""
	}
	rest := code[start+len("const "):]
	end := len(rest)
	for _, kw := range []string{"\nfunc ", "\ntype ", "\nconst ", "\nvar "} {
		if i := strings.Index(rest, kw); i >= 0 && i < end {
			end = i
		}
	}
	return code[start : start+len("const ")+end]
}
