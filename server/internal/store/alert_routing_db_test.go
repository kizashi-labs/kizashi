package store

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/google/uuid"
)

// alert_routing_rules に RLS は掛かっていない。テナントの境界は
// AlertRoutingStore の WHERE だけなので、それを実 DB で留める。

func routingStore(t *testing.T) (*AlertRoutingStore, *DB, string, string) {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping DB integration tests")
	}
	ctx := context.Background()
	db, err := Connect(ctx, url)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(db.Close)
	var tenants []string
	for i := 0; i < 2; i++ {
		id := uuid.NewString()
		if _, err := db.Pool().Exec(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $3)`,
			id, "routing-"+id[:8], "routing-"+id[:8]); err != nil {
			t.Fatalf("tenant: %v", err)
		}
		tenants = append(tenants, id)
	}
	t.Cleanup(func() {
		for _, id := range tenants {
			_, _ = db.Pool().Exec(context.Background(), `DELETE FROM alert_routing_rules WHERE tenant_id = $1`, id)
			_, _ = db.Pool().Exec(context.Background(), `DELETE FROM tenants WHERE id = $1`, id)
		}
	})
	return NewAlertRoutingStore(db.Pool()), db, tenants[0], tenants[1]
}

func TestRoutingRulesStayInsideTheirTenant(t *testing.T) {
	s, _, a, b := routingStore(t)
	ctx := context.Background()
	in := AlertRoutingRuleInput{Name: "A の呼び出し", Conditions: json.RawMessage(`{"min_severity":9}`),
		ChannelIDs: []string{uuid.NewString()}, Enabled: true}
	r, err := s.Create(ctx, a, in)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if got, _ := s.List(ctx, b); len(got) != 0 {
		t.Errorf("B から A のルールが %d 件見えます", len(got))
	}
	if _, err := s.Get(ctx, b, r.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("B から A のルールを読めています: %v", err)
	}
	if _, err := s.Update(ctx, b, r.ID, in); !errors.Is(err, ErrNotFound) {
		t.Errorf("B から A のルールを書き換えられます: %v", err)
	}
	if err := s.Delete(ctx, b, r.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("B から A のルールを消せます: %v", err)
	}
	if err := s.Reorder(ctx, b, []string{r.ID}); !errors.Is(err, ErrNotFound) {
		t.Errorf("B から A のルールを並べ替えられます: %v", err)
	}
	if got, _ := s.List(ctx, a); len(got) != 1 || got[0].ChannelIDs[0] != in.ChannelIDs[0] {
		t.Errorf("A のルールが残っていません: %+v", got)
	}
}

func TestRoutingRulesAreListedInPriorityOrderAndReorderable(t *testing.T) {
	s, _, a, _ := routingStore(t)
	ctx := context.Background()
	var ids []string
	for _, n := range []string{"1", "2", "3"} {
		r, err := s.Create(ctx, a, AlertRoutingRuleInput{Name: n, Conditions: json.RawMessage(`{}`),
			ChannelIDs: []string{uuid.NewString()}, Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, r.ID)
	}
	got, _ := s.List(ctx, a)
	if len(got) != 3 || got[0].Name != "1" || got[2].Name != "3" {
		t.Fatalf("priority 0 の作成が末尾に付いていません: %+v", got)
	}
	if err := s.Reorder(ctx, a, []string{ids[2], ids[0], ids[1]}); err != nil {
		t.Fatal(err)
	}
	got, _ = s.List(ctx, a)
	if got[0].Name != "3" || got[1].Name != "1" || got[2].Name != "2" {
		t.Errorf("並べ替えが効いていません: %s %s %s", got[0].Name, got[1].Name, got[2].Name)
	}
	// 1 本でも知らない ID が混じれば、何も変えない。
	if err := s.Reorder(ctx, a, []string{ids[0], uuid.NewString()}); err == nil {
		t.Error("知らない ID を含む並べ替えを受けました")
	}
	again, _ := s.List(ctx, a)
	if again[0].Name != "3" {
		t.Error("失敗した並べ替えの一部が残っています")
	}
	if err := s.RecordMatch(ctx, ids[1]); err != nil {
		t.Fatal(err)
	}
	r, _ := s.Get(ctx, a, ids[1])
	if r.MatchCount != 1 || r.LastMatchedAt == nil {
		t.Errorf("一致件数が記録されていません: %+v", r)
	}
	st, err := s.Stats(ctx, a)
	if err != nil || st.Rules != 3 || st.MatchedTotal != 1 {
		t.Errorf("集計 %+v %v", st, err)
	}
}

func TestRouteFactsReadsTheAlertRow(t *testing.T) {
	s, db, a, _ := routingStore(t)
	ctx := context.Background()
	if _, found, err := s.RouteFacts(ctx, uuid.NewString()); found || err != nil {
		t.Errorf("無いアラートは found=false・誤りなしであるべき: %v %v", found, err)
	}
	// UUID として読めない ID（CSPM・プレイブックの文言など）も同じ。主キーで引く
	// ために Go 側で先に弾くので、`$1::uuid` のエラーにしてはいけない（台帳 P4-39）。
	if _, found, err := s.RouteFacts(ctx, "playbook"); found || err != nil {
		t.Errorf("UUID でない ID は found=false・誤りなしであるべき: %v %v", found, err)
	}
	id := uuid.NewString()
	if _, err := db.Pool().Exec(WithSystemAccess(ctx), `INSERT INTO alerts (id, severity, title, mitre_technique, rule_key, tenant_id)
		VALUES ($1, 8, 'routing facts', 'T1003.001', 'builtin:Mimikatz', $2)`, id, a); err != nil {
		t.Fatalf("alert: %v", err)
	}
	t.Cleanup(func() {
		_, _ = db.Pool().Exec(WithSystemAccess(context.Background()), `DELETE FROM alerts WHERE id = $1`, id)
	})
	f, found, err := s.RouteFacts(ctx, id)
	if err != nil || !found {
		t.Fatalf("found=%v err=%v", found, err)
	}
	// rule_id の無い組み込み Sigma でも、規則名は rule_key から引ける（本番の通知と同じ名前）。
	if f.Severity != 8 || f.RuleKey != "builtin:Mimikatz" || f.RuleName != "Mimikatz" ||
		f.MitreTechnique != "T1003.001" || f.TenantID != a {
		t.Errorf("属性 %+v", f)
	}
}
