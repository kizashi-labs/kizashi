package store

import (
	"context"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 親（アラート・インシデント）を通じて持ち主が決まり、RLS を持たない表を、
// **名前で固定します。**
//
// ## なぜ要るのか
//
// `tenant_policy_ratchet_test.go` が数えるのは「`tenant_id` / `agent_id` を
// 持つのに方針が無い表」です。**列そのものが無い表は最初から対象外**で、
// `ai_triage_results` のように `alert_id` だけを持つ表は、どの検査にも
// 映っていませんでした（台帳 P1-4、2026-12-18）。
//
// これらの表は、台帳 P1-4 の決定（2026-09-30「テナント列は足さず、
// アラート／端末の持ち主で絞る」）どおり、**handler が親の持ち主を確かめる
// ことだけで**分離しています。DB は何も守りません —— 経路を 1 本足して
// 親の照合を書き忘れれば、全テナントの行が出ます。守っているのは
// 表ごとの handler 試験だけで、**新しい表が増えたことは誰も報告しません。**
//
// ## 何を数えているか
//
// `alert_id` または `incident_id` を持ち、`tenant_id` も `agent_id` も
// 持たず、RLS を有効にしていない表。`tenant_id` / `agent_id` を持つ表は
// 隣のラチェットが見るので、ここでは数えません（二重に数えない）。
//
// **親の列はこの 2 つだけです。** `playbook_id` や `rule_id` のように
// 全テナント共通の定義を指す列は、持ち主を決めません。ほかの親
// （チケット・ケースなど）を通じて持ち主が決まる表は、まだ数えていません。
//
// ## 一覧は減る方向にしか動きません
//
// 増えたら落ちます（**新しく足した表の持ち主を、誰も確かめていません**）。
// 減っても落ちます（**列か方針を足したのに、一覧から消えていません**）。
//
// ## ここに足すとき
//
// 表を足す前に、テナント列（と、張れるなら RLS）を足せないかを先に考えて
// ください —— 足せばこの一覧にも隣の一覧にも載りません。足せない事情が
// あるなら、**どの経路が・何の持ち主で絞っているか**と、それを見る試験の
// 名前を書いて足してください。
var indirectlyOwnedTablesWithoutPolicy = []string{
	"ai_triage_results",        // アラートの持ち主（triageResultInTenant）。triage_history_tenant_test.go・ai_triage_feedback_test.go
	"alert_comments",           // アラートの持ち主（store.AlertInTenant）。comment_parent_tenant_test.go
	"alert_status_changes",     // アラートの持ち主。集計で読む指標は結合する alerts 側で絞る
	"auto_response_executions", // 規則のテナント（ListExecutions が先に GetRule）
	"incident_alerts",          // インシデントの持ち主（store.IncidentInTenant）。集計は alerts 側で絞る
	"incident_comments",        // インシデントの持ち主。comment_parent_tenant_test.go
	"incident_notes",           // インシデントの持ち主。comment_parent_tenant_test.go
	"oncall_events",            // 連携先（oncall_integrations）のテナント。oncall_tenant_test.go
	"playbook_executions",      // インシデントの持ち主（定義は全テナント共通）
	"playbook_runs",            // アラートの持ち主（定義は全テナント共通）。triage_history_tenant_test.go
	"sla_tracking",             // 読み手が無い（SLA は状態変更の記録から測る。#1614）
	"tier1_triage_decisions",   // アラートの持ち主。triage_history_tenant_test.go
}

// indirectOwnerColumns は、行の持ち主を親から決める列です。
var indirectOwnerColumns = []string{"alert_id", "incident_id"}

// ratchetPool は、CI では DB が無いことを skip で済ませません。
//
// `rlsPool` は TEST_DATABASE_URL が無ければ skip します。手元ではそれで
// よいのですが、CI の DB つきジョブで環境変数が外れると、この検査は
// **何も見ないまま緑**になります。
func ratchetPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	if os.Getenv("TEST_DATABASE_URL") == "" && os.Getenv("GITHUB_ACTIONS") == "true" {
		t.Fatal("CI で TEST_DATABASE_URL がありません。**skip すると、この検査は何も見ずに緑になります** —— " +
			"DB つきのジョブで走らせてください")
	}
	return rlsPool(t)
}

// liveIndirectlyOwnedTablesWithoutPolicy は、いまの DB の姿を数えます。
func liveIndirectlyOwnedTablesWithoutPolicy(t *testing.T) []string {
	t.Helper()
	rows, err := ratchetPool(t).Query(context.Background(), `
		SELECT c.relname
		  FROM pg_class c
		  JOIN pg_namespace n ON n.oid = c.relnamespace
		 WHERE n.nspname = 'public'
		   AND c.relkind = 'r'
		   AND NOT c.relrowsecurity
		   AND EXISTS (
		       SELECT 1 FROM information_schema.columns col
		        WHERE col.table_schema = 'public'
		          AND col.table_name = c.relname
		          AND col.column_name = ANY($1))
		   AND NOT EXISTS (
		       SELECT 1 FROM information_schema.columns col
		        WHERE col.table_schema = 'public'
		          AND col.table_name = c.relname
		          AND col.column_name IN ('agent_id','tenant_id'))
		 ORDER BY 1`, indirectOwnerColumns)
	if err != nil {
		t.Fatalf("表を数えられません: %v", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan: %v", err)
		}
		out = append(out, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows: %v", err)
	}
	return out
}

func TestNoNewIndirectlyOwnedTableGoesUnwatched(t *testing.T) {
	live := liveIndirectlyOwnedTablesWithoutPolicy(t)

	// **走査が届いているかの負の対照。** 0 件は「全部塞がった」ではなく、
	// ほぼ確実に「問い合わせが何も見ていない」です（migration 未適用の DB、
	// スキーマ違い、権限で information_schema が絞られている）。
	if len(live) == 0 {
		t.Fatal("親を通じて持ち主が決まる表が 0 件でした。" +
			"**全部塞がったのではなく、走査が壊れています** —— " +
			"migration 適用済みの DB を、列を読める権限で指しているか確かめてください")
	}

	added, closed := ratchetDiff(indirectlyOwnedTablesWithoutPolicy, live)
	for _, n := range added {
		t.Errorf("%s は alert_id / incident_id で親を指しますが、テナント列も RLS 方針もありません。"+
			"**DB は何も守らず、handler が親の持ち主を確かめ忘れれば全テナントの行が出ます。** "+
			"テナント列（と方針）を足せないか先に考え、足せないなら "+
			"indirectlyOwnedTablesWithoutPolicy に、どの経路が何の持ち主で絞っているかと、"+
			"それを見る試験の名前を書いて足してください", n)
	}
	for _, n := range closed {
		t.Errorf("%s はこの一覧の条件から外れました（テナント列か方針を持った、または表が消えた）。"+
			"indirectlyOwnedTablesWithoutPolicy から消してください"+
			"（**消し忘れると、次に同じ名前の表が漏れても気づけません**）。"+
			"テナント列を足したなら、隣の tenantScopedTablesWithoutPolicy に載るかも確かめてください", n)
	}
	if len(added) == 0 && len(closed) == 0 {
		t.Logf("親を通じて持ち主が決まる、方針の無い表: %d 件（一覧と一致）", len(live))
	}
}

// 2 つの一覧は重ならないこと。重なれば、どちらかの走査が条件を外しています。
func TestIndirectAndTenantRatchetsDoNotOverlap(t *testing.T) {
	pinned := map[string]bool{}
	for _, n := range tenantScopedTablesWithoutPolicy {
		pinned[n] = true
	}
	for _, n := range indirectlyOwnedTablesWithoutPolicy {
		if pinned[n] {
			t.Errorf("%s が両方の一覧にあります。tenant_id / agent_id を持つなら隣の一覧だけに載せてください", n)
		}
	}
}
