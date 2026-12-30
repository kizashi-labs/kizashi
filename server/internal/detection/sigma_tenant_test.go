package detection

import (
	"context"
	"errors"
	"testing"
	"time"

	detectionrules "github.com/edr-platform/server/internal/detection/rules"
	"github.com/jackc/pgx/v5/pgxpool"
)

const tenantProbeRule = `
title: Tenant Probe
logsource:
  product: linux
  category: process_creation
detection:
  sel:
    CommandLine|contains: 'tenant-probe'
  condition: sel
level: high
`

const (
	tenantA = "aaaaaaaa-0000-0000-0000-000000000001"
	tenantB = "bbbbbbbb-0000-0000-0000-000000000002"
)

func tenantProbeEvent() map[string]interface{} {
	return map[string]interface{}{"type": "process", "platform": "linux", "agent_id": "agent-1", "commandLine": "sh -c tenant-probe"}
}

// api 側（AlertPipeline の SigmaEvaluator）でも、テナントの DB ルールはそのテナントの
// 端末にだけ当たること（段階 2）。rules テーブルの行から読む経路（loadDBRuleRow）で
// 確かめる —— loadDBRule を直に呼ぶと、行の tenant_id を運び忘れても緑になる。
func TestSigmaEvaluatorTenantRulesApplyOnlyToTheirTenant(t *testing.T) {
	e := NewSigmaEvaluator()
	if err := e.loadDBRuleRow(dbSigmaRow{ID: "r-a", Name: "a", Content: tenantProbeRule, TenantID: tenantA}); err != nil {
		t.Fatal(err)
	}
	if !e.HasTenantRules() {
		t.Fatal("HasTenantRules = false。行の tenant_id が評価器まで届いていません")
	}
	for _, tc := range []struct {
		name, tenant string
		want         int
	}{
		{"持ち主のテナント", tenantA, 1},
		{"ほかのテナント", tenantB, 0},
		{"テナント不明", "", 0},
	} {
		if got := len(e.EvaluateEventForTenant(tenantProbeEvent(), tc.tenant)); got != tc.want {
			t.Errorf("%s: 一致 %d 件, want %d", tc.name, got, tc.want)
		}
	}
	if got := len(e.EvaluateEvent(tenantProbeEvent())); got != 0 {
		t.Errorf("EvaluateEvent（テナント不明）がテナントのルールを %d 件当てました", got)
	}

	// 共有のルール（tenant_id NULL → ""）は全テナントに当たる。
	s := NewSigmaEvaluator()
	if err := s.loadDBRuleRow(dbSigmaRow{ID: "r-s", Name: "s", Content: tenantProbeRule}); err != nil {
		t.Fatal(err)
	}
	for _, tenant := range []string{tenantA, tenantB, ""} {
		if got := len(s.EvaluateEventForTenant(tenantProbeEvent(), tenant)); got != 1 {
			t.Errorf("共有のルールがテナント %q で %d 件, want 1", tenant, got)
		}
	}

	// ClearRules（読み直し）で数も戻ること。
	e.ClearRules()
	if e.HasTenantRules() {
		t.Error("ClearRules の後も HasTenantRules = true")
	}
}

// AlertPipeline は、テナントのルールがあるときだけ端末のテナントを引き、その
// テナントのルールを当てる。無ければ引かない（毎イベントの DB 照会を足さない）。
func TestAlertPipelineSigmaTenant(t *testing.T) {
	calls := 0
	resolver := func(_ context.Context, agentID string) (string, error) {
		calls++
		if agentID != "agent-1" {
			t.Errorf("引いた端末 = %q, want agent-1", agentID)
		}
		return tenantA, nil
	}

	p := &AlertPipeline{sigma: NewSigmaEvaluator()}
	p.SetTenantResolver(resolver)
	if got := p.sigmaTenant(context.Background(), tenantProbeEvent()); got != "" || calls != 0 {
		t.Errorf("テナントのルールが無いのに引きました（tenant=%q calls=%d）", got, calls)
	}

	if err := p.sigma.loadDBRuleRow(dbSigmaRow{ID: "r-a", Name: "a", Content: tenantProbeRule, TenantID: tenantA}); err != nil {
		t.Fatal(err)
	}
	if got := p.sigmaTenant(context.Background(), tenantProbeEvent()); got != tenantA {
		t.Errorf("sigmaTenant = %q, want %q", got, tenantA)
	}

	// 引けなかったら共有のルールだけ（ほかのテナントのルールは当てない）。
	p.SetTenantResolver(func(context.Context, string) (string, error) { return "", errors.New("db down") })
	if got := p.sigmaTenant(context.Background(), tenantProbeEvent()); got != "" {
		t.Errorf("引けなかったときの tenant = %q, want \"\"", got)
	}
}

// detection の Engine も同じ（RuleEngine 側）。
func TestEngineRuleTenant(t *testing.T) {
	re := detectionrules.NewRuleEngine()
	e := &Engine{rules: re}
	calls := 0
	e.SetTenantResolver(func(context.Context, string) (string, error) { calls++; return tenantA, nil })

	if got := e.ruleTenant(context.Background(), "agent-1"); got != "" || calls != 0 {
		t.Errorf("テナントのルールが無いのに引きました（tenant=%q calls=%d）", got, calls)
	}
	re.LoadRules([]*detectionrules.DetectionRule{{ID: "t", Name: "t", Type: "sigma", Enabled: true, Content: tenantProbeRule, TenantID: tenantA}})
	if got := e.ruleTenant(context.Background(), "agent-1"); got != tenantA {
		t.Errorf("ruleTenant = %q, want %q", got, tenantA)
	}
}

// 同じ題名の共有のルール（ここではビルトイン）とテナントのルールが同じ端末の同じ
// イベントに当たったとき、5 分間の畳み込みで片方が捨てられないこと（Codex の指摘、#2106）。
// 題名だけを鍵にすると、テナントのルールのアラート（重大度・rule_id）が残らない。
func TestSigmaDedupKeySeparatesSameTitledRulesOfDifferentOwners(t *testing.T) {
	e := NewSigmaEvaluator()
	if err := e.LoadRule(tenantProbeRule); err != nil {
		t.Fatal(err)
	}
	if err := e.loadDBRuleRow(dbSigmaRow{ID: "r-a", Name: "a", Content: tenantProbeRule, TenantID: tenantA, Severity: 9}); err != nil {
		t.Fatal(err)
	}
	matches := e.EvaluateEventForTenant(tenantProbeEvent(), tenantA)
	if len(matches) != 2 {
		t.Fatalf("一致 %d 件, want 2（ビルトインとテナントのルール）", len(matches))
	}
	p := &AlertPipeline{dedupCache: map[string]time.Time{}}
	for _, m := range matches {
		if p.isDuplicate(sigmaDedupKey("agent-1", m), 5*time.Minute) {
			t.Errorf("rule_id=%q の一致が、同名の別のルールの一致として畳まれました", m.RuleID)
		}
	}
	// 同じルールの 2 回目は今までどおり畳む。
	if !p.isDuplicate(sigmaDedupKey("agent-1", matches[1]), 5*time.Minute) {
		t.Error("同じルールの 2 回目が畳まれていません")
	}
}

// 読み直し（rules.invalidate のたび。段階 2）は、DB が読めなければ今のルールを残す。
// 以前は先に空にしてから読み直していたので、失敗すると評価器が空のまま（ビルトインも
// 含めて何も当たらない）になった。
func TestSigmaReloadKeepsRulesWhenTheDBCannotBeRead(t *testing.T) {
	pool := detectionTestPool(t)
	e := NewSigmaEvaluator()
	LoadBuiltinRules(e)
	if err := e.loadDBRuleRow(dbSigmaRow{ID: "r-a", Name: "a", Content: tenantProbeRule, TenantID: tenantA}); err != nil {
		t.Fatal(err)
	}
	before := e.RuleCount()
	if before == 0 {
		t.Fatal("ビルトインが読めていません")
	}

	closed, err := pgxpool.New(context.Background(), pool.Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	if err := e.ReloadFromDB(closed); err == nil {
		t.Fatal("閉じた接続で読み直しが成功しました（試験の前提が崩れています）")
	}
	if got := e.RuleCount(); got != before {
		t.Errorf("読み直しの失敗でルールが %d → %d 本になりました。今のルールを残すこと", before, got)
	}
	if !e.HasTenantRules() {
		t.Error("読み直しの失敗でテナントのルールが消えました")
	}

	// 読めれば差し替わる（テナントの手で足したルールはここで消え、DB の中身になる）。
	if err := e.ReloadFromDB(pool); err != nil {
		t.Fatalf("読み直せません: %v", err)
	}
	if e.RuleCount() == 0 {
		t.Error("読み直した後にルールが 0 本です")
	}
}
