package store

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// 集計は一覧の 1 ページ（per_page 既定 20・上限 100）で切れないこと。
//
// 見直し B2（2026-12-18）: 画面が `/alerts?limit=500` を数えていたが、一覧は
// `limit` を読まないので母集団は先頭 20 件だった。ここでは 20 件を超える
// 母集団（2 台・3 日・複数の重大度と状態）を作り、全件が数えられることを見る。
//
// 他の試験の行と混ざらないよう、作成時刻を 2001 年に寄せて期間で絞る。
//
// TEST_DATABASE_URL が無ければ飛ばします。
func TestAggregateAlertsCountsBeyondOnePage(t *testing.T) {
	pool := roundtripDB(t)
	tenant := makeTenant(t, pool)
	ctx := tenantCtx(tenant)
	agentA := makeAgent(t, pool, tenant)
	agentB := makeAgent(t, pool, tenant)
	s := &AlertStore{pool: pool}

	base := time.Date(2001, 3, 1, 12, 0, 0, 0, time.UTC)
	type row struct {
		agent    string
		severity int
		status   string
		day      int
	}
	var rows []row
	// 端末 A: 30 件（重大 9 が 12 件・5 が 18 件）、3 日に散らす
	for i := 0; i < 30; i++ {
		sev, st := 5, "resolved"
		if i < 12 {
			sev, st = 9, "open"
		}
		rows = append(rows, row{agentA, sev, st, i % 3})
	}
	// 端末 B: 15 件（重大 7、open）、1 日目だけ
	for i := 0; i < 15; i++ {
		rows = append(rows, row{agentB, 7, "open", 1})
	}
	var ids []string
	for _, r := range rows {
		id := uuid.NewString()
		ids = append(ids, id)
		if err := s.SaveAlert(ctx, &StoredAlert{ID: id, AgentID: r.agent, Severity: r.severity, Status: r.status, Title: "b2 aggregate"}); err != nil {
			t.Fatalf("保存できません: %v", err)
		}
		at := base.AddDate(0, 0, r.day)
		if _, err := pool.Exec(ctx, `UPDATE alerts SET created_at = $2 WHERE id = $1`, id, at); err != nil {
			t.Fatalf("作成時刻を寄せられません: %v", err)
		}
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM alerts WHERE id = ANY($1)`, ids)
	})

	from, to := base.AddDate(0, 0, -1), base.AddDate(0, 0, 5)
	f := AlertFilter{FromTime: &from, ToTime: &to}

	agg, err := s.AggregateAlerts(ctx, f, AlertAggregateOptions{ByDay: true, TopAgents: 1})
	if err != nil {
		t.Fatalf("AggregateAlerts: %v", err)
	}
	if agg.Total != 45 {
		t.Errorf("total = %d, want 45（1 ページで切れていないこと）", agg.Total)
	}
	if agg.BySeverity[9] != 12 || agg.BySeverity[7] != 15 || agg.BySeverity[5] != 18 {
		t.Errorf("by_severity = %v", agg.BySeverity)
	}
	if agg.ByStatus["open"] != 27 || agg.ByStatus["resolved"] != 18 {
		t.Errorf("by_status = %v", agg.ByStatus)
	}
	if len(agg.ByDay) != 3 || agg.ByDay[0].Day != "2001-03-01" || agg.ByDay[1].Total != 10+15 {
		t.Errorf("by_day = %+v", agg.ByDay)
	}
	if len(agg.ByAgent) != 1 || agg.ByAgent[0].AgentID != agentA || agg.ByAgent[0].Count != 30 {
		t.Errorf("by_agent（上位 1 台）= %+v, want %s=30", agg.ByAgent, agentA)
	}

	// 一覧と同じ条件で、一覧の total と一致すること（画面の数字を一覧で確かめられる）
	open := f
	open.Status = "open"
	_, listTotal, err := s.ListAlerts(ctx, AlertFilter{Status: "open", FromTime: &from, ToTime: &to, Limit: 20})
	if err != nil {
		t.Fatalf("ListAlerts: %v", err)
	}
	openAgg, err := s.AggregateAlerts(ctx, open, AlertAggregateOptions{TopAgents: 10})
	if err != nil {
		t.Fatalf("AggregateAlerts(open): %v", err)
	}
	if openAgg.Total != listTotal || openAgg.Total != 27 {
		t.Errorf("open: 集計 %d / 一覧の total %d, want 27", openAgg.Total, listTotal)
	}
	if len(openAgg.ByAgent) != 2 || openAgg.ByAgent[0].AgentID != agentB || openAgg.ByAgent[0].Count != 15 {
		t.Errorf("open の by_agent = %+v, want 先頭 %s=15", openAgg.ByAgent, agentB)
	}
	if openAgg.ByDay != nil {
		t.Errorf("求めていない日別を返しています: %+v", openAgg.ByDay)
	}
}
