package detection

import (
	"context"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/store"
	"github.com/google/uuid"
)

// rules テーブルから読む経路（本番の入口）で、行の tenant_id が評価器まで届き、
// **同じ題名の共有のルールとテナントのルールが両方読まれる**こと（段階 2）。
// 題名の衝突を持ち主ごとに見ないと、テナントのルールは共有のルールと同名というだけで
// 黙って読み飛ばされる（読込みの記録上は skipped が 1 増えるだけ）。
func TestDBSigmaLoaderCarriesTenantAndKeepsSameTitleAcrossOwners(t *testing.T) {
	pool := detectionTestPool(t)
	ctx := context.Background()

	tenant := uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $3)`,
		tenant, "rules "+tenant[:8], "rt-"+tenant[:8]); err != nil {
		t.Fatalf("テナントを作れません: %v", err)
	}
	title := "Tenant Loader Probe " + tenant[:8]
	content := `
title: ` + title + `
logsource:
  product: linux
  category: process_creation
detection:
  sel:
    CommandLine|contains: 'loader-probe-` + tenant[:8] + `'
  condition: sel
level: high
`
	sharedID, tenantID := uuid.NewString(), uuid.NewString()
	for _, r := range []struct {
		id     string
		tenant any
	}{{sharedID, nil}, {tenantID, tenant}} {
		if _, err := pool.Exec(ctx,
			`INSERT INTO rules (id, name, type, severity, content, enabled, tenant_id) VALUES ($1, $2, 'sigma', 7, $3, true, $4)`,
			r.id, title, content, r.tenant); err != nil {
			t.Fatalf("ルールを作れません: %v", err)
		}
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, `DELETE FROM rules WHERE id = ANY($1::uuid[])`, []string{sharedID, tenantID})
		_, _ = pool.Exec(ctx, `DELETE FROM tenants WHERE id = $1`, tenant)
	})

	e := NewSigmaEvaluator()
	if err := loadSigmaRulesFromPoolTyped(e, pool); err != nil {
		t.Fatalf("読み込めません: %v", err)
	}
	evt := map[string]interface{}{"type": "process", "platform": "linux", "commandLine": "sh -c loader-probe-" + tenant[:8]}

	ids := func(tenant string) map[string]bool {
		out := map[string]bool{}
		for _, m := range e.EvaluateEventForTenant(evt, tenant) {
			out[m.RuleID] = true
		}
		return out
	}
	if got := ids(tenant); !got[sharedID] || !got[tenantID] {
		t.Errorf("持ち主のテナント: 一致 %v, want 共有 %s とテナント %s の両方", got, sharedID, tenantID)
	}
	if got := ids(uuid.NewString()); !got[sharedID] || got[tenantID] {
		t.Errorf("ほかのテナント: 一致 %v, want 共有 %s だけ", got, sharedID)
	}
}

// RLS（migration 568）の下でも、api の Sigma の読み込みはテナントのルールを読むこと。
// 名乗らずに読むと共有のルールしか見えず、テナントのルールが黙って評価から抜ける
// （読み込みの記録上は件数が少し減るだけ）。アプリと同じ edr_app ロールの接続で読む。
func TestDBSigmaLoaderSeesTenantRulesUnderRLS(t *testing.T) {
	admin := detectionTestPool(t)
	ctx := context.Background()
	// 本番と同じ store.Connect で繋ぐ（ctx の名乗りを接続に載せる PrepareConn を通すため）。
	url := admin.Config().ConnString()
	sep := "?"
	if strings.Contains(url, "?") {
		sep = "&"
	}
	db, err := store.Connect(ctx, url+sep+"options=-c%20role%3Dedr_app")
	if err != nil {
		t.Skipf("edr_app ロールで繋げません: %v", err)
	}
	t.Cleanup(db.Close)
	app := db.Pool()
	var role string
	if err := app.QueryRow(ctx, `SELECT current_user`).Scan(&role); err != nil || role != "edr_app" {
		t.Skipf("edr_app ロールで繋げません: %v %q", err, role)
	}

	tenant := uuid.NewString()
	if _, err := admin.Exec(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $3)`,
		tenant, "rls-loader "+tenant[:8], "rl-"+tenant[:8]); err != nil {
		t.Fatal(err)
	}
	id := uuid.NewString()
	content := "title: RLS Loader Probe " + tenant[:8] + "\nlogsource:\n  category: process_creation\ndetection:\n  sel:\n    CommandLine|contains: x\n  condition: sel\nlevel: high\n"
	if _, err := admin.Exec(ctx,
		`INSERT INTO rules (id, name, type, severity, content, enabled, tenant_id) VALUES ($1, $2, 'sigma', 7, $3, true, $4)`,
		id, "rls-loader-"+tenant[:8], content, tenant); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), `DELETE FROM rules WHERE id = $1`, id)
		_, _ = admin.Exec(context.Background(), `DELETE FROM tenants WHERE id = $1`, tenant)
	})

	e := NewSigmaEvaluator()
	if err := loadSigmaRulesFromPoolTyped(e, app); err != nil {
		t.Fatalf("読み込めません: %v", err)
	}
	if !e.HasTenantRules() {
		t.Fatal("edr_app の接続でテナントのルールが読めていません。読み込みが全テナントを名乗っていません")
	}
}
