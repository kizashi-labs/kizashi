package scheduler

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

// P5-45: エージェント自身がメモリ上限を超え続けている端末を、健全性アラータが
// 鳴らすこと。
//
// RHEL 機（ip-10-0-0-11）は 2026-11-21〜12-02 の 12 日間、上限 150MB を
// 超え続け、10 秒ごとに GC を強制していた。端末のログには 1.4.55 から
// `mem_over_limit_sustained=true` が出るが、ログは誰も読まない。
//
// ★表は本物のスキーマから写す（`LIKE public.agents`）。手書きの使い捨て表は
// migration の列名と食い違っても緑のまま残る。
func TestSelfMemoryAlertFiresOnlyOnSustainedFreshOnline(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL 未設定のためスキップ（CI では設定される）")
	}
	ctx := context.Background()
	pool, cleanup := scopedPool(t, dsn, "self_memory_alert_test")
	defer cleanup()
	if _, err := pool.Exec(ctx, `
		CREATE TABLE agents (LIKE public.agents INCLUDING DEFAULTS);
		INSERT INTO agents (id, hostname, os_type, status, mem_limit_mb, mem_over_limit_s, mem_over_limit_sustained, mem_reported_at) VALUES
			-- 12 日間超え続けた RHEL 機の形。
			('11111111-1111-1111-1111-111111111111', 'rhel-over',    'linux',   'online',  150, 1036800, true,  NOW()),
			-- 一瞬だけ超えて戻る形（ENDPOINT-01: 1 日 0〜3 回）。
			('22222222-2222-2222-2222-222222222222', 'win-blip',     'windows', 'online',  150, 10,      false, NOW()),
			-- 報告しない版（列は NULL）。
			('33333333-3333-3333-3333-333333333333', 'old-version',  'linux',   'online',  NULL, NULL,   NULL,  NULL),
			-- 報告が止まった（古い版へ戻した等）。「まだ超えている」とは言わない。
			('44444444-4444-4444-4444-444444444444', 'went-quiet',   'linux',   'online',  150, 600,     true,  NOW() - INTERVAL '1 hour'),
			-- 止まった端末。
			('55555555-5555-5555-5555-555555555555', 'retired',      'linux',   'offline', 150, 600,     true,  NOW());`); err != nil {
		t.Fatalf("agents 準備失敗: %v", err)
	}

	got := (&AgentHealthAlerter{pool: pool}).checkSelfMemorySustained(ctx)
	var hosts []string
	for _, g := range got {
		hosts = append(hosts, g.hostname)
	}
	if len(got) != 1 || got[0].hostname != "rhel-over" {
		t.Fatalf("鳴らした端末 = %v。超え続けていて、報告が新しく、online の rhel-over だけであるべきです", hosts)
	}
	g := got[0]
	if !strings.HasSuffix(g.title, selfMemoryTitleSuffix) {
		t.Errorf("題 %q が %q で終わっていません（自動クローズが照合できません）", g.title, selfMemoryTitleSuffix)
	}
	if g.dedupFor != degradedSensorDedupWindow {
		t.Errorf("dedup 窓が %v。続いている状態なので %v であるべきです", g.dedupFor, degradedSensorDedupWindow)
	}
	// 本文に上限と続いた長さが出ること（5 分と 12 日を読み分けられるように）。
	for _, want := range []string{"150 MB", "288h0m0s"} {
		if !strings.Contains(g.description, want) {
			t.Errorf("本文に %q がありません: %q", want, g.description)
		}
	}
}

// 新しい報告が「もう超えていない」と言ったときだけ閉じる。報告が止まった
// だけでは閉じない（止まったのは直ったからとは限らない）。
func TestSelfMemoryAlertClosesOnlyOnAFreshRecovery(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL 未設定のためスキップ（CI では設定される）")
	}
	ctx := context.Background()
	pool, cleanup := scopedPool(t, dsn, "self_memory_resolve_test")
	defer cleanup()
	title := func(h string) string { return "エージェント " + h + selfMemoryTitleSuffix }
	if _, err := pool.Exec(ctx, `
		CREATE TABLE agents (LIKE public.agents INCLUDING DEFAULTS);
		CREATE TABLE alerts (LIKE public.alerts INCLUDING DEFAULTS);
		INSERT INTO agents (id, hostname, os_type, status, mem_over_limit_sustained, mem_reported_at) VALUES
			('11111111-1111-1111-1111-111111111111', 'recovered',  'linux', 'online', false, NOW()),
			('22222222-2222-2222-2222-222222222222', 'went-quiet', 'linux', 'online', false, NOW() - INTERVAL '1 hour'),
			('33333333-3333-3333-3333-333333333333', 'still-over', 'linux', 'online', true,  NOW());`); err != nil {
		t.Fatalf("準備失敗: %v", err)
	}
	for id, h := range map[string]string{
		"11111111-1111-1111-1111-111111111111": "recovered",
		"22222222-2222-2222-2222-222222222222": "went-quiet",
		"33333333-3333-3333-3333-333333333333": "still-over",
	} {
		if _, err := pool.Exec(ctx,
			`INSERT INTO alerts (agent_id, title, description, severity, status, source, created_at, updated_at)
			 VALUES ($1::uuid, $2, 'x', 3, 'open', 'agent_health', NOW(), NOW())`, id, title(h)); err != nil {
			t.Fatalf("alerts 準備失敗: %v", err)
		}
	}

	(&AgentHealthAlerter{pool: pool}).resolveRecoveredSelfMemoryAlerts(ctx)

	status := func(h string) string {
		var s string
		if err := pool.QueryRow(ctx, `SELECT status FROM alerts WHERE title = $1`, title(h)).Scan(&s); err != nil {
			t.Fatalf("%s: %v", h, err)
		}
		return s
	}
	if s := status("recovered"); s != "auto_resolved" {
		t.Errorf("新しい報告で収まった端末の警報が %s のままです", s)
	}
	if s := status("went-quiet"); s != "open" {
		t.Errorf("報告が止まっただけの端末の警報を %s にしました（直ったとは限りません）", s)
	}
	if s := status("still-over"); s != "open" {
		t.Errorf("まだ超えている端末の警報を %s にしました", s)
	}
}

// 判定と自動クローズが周期の中で呼ばれていること。どちらも単体では上の
// 試験が通るので、checkHealth から外れても何も落ちない —— 鳴らない警報は
// 無い警報と同じ形をしている。
func TestCheckHealthRunsTheSelfMemoryCheck(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "agent_health_alerter.go", nil, 0)
	if err != nil {
		t.Fatalf("agent_health_alerter.go を parse できません: %v", err)
	}
	called := map[string]bool{}
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "checkHealth" {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
					called[sel.Sel.Name] = true
				}
			}
			return true
		})
	}
	for _, want := range []string{"checkSelfMemorySustained", "resolveRecoveredSelfMemoryAlerts"} {
		if !called[want] {
			t.Errorf("checkHealth が %s を呼んでいません", want)
		}
	}
	// 負の対照: 走査が何も拾わずに通っているのではないこと。
	if !called["checkDegradedSensors"] {
		t.Fatal("checkHealth の呼び出しを 1 つも拾えていません（走査が壊れています）")
	}
}
