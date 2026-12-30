package detection

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/ml"
	"github.com/edr-platform/server/internal/store"
)

// /admin/ml/ueba-scores の材料。要求者のテナントで行を読み、detection と同じ
// 作り方（WarmUpUEBAProfiles）で点数を作り直すこと。
func TestTenantUEBASourceRebuildsFromTheTenantsAlerts(t *testing.T) {
	now := time.Now()
	half := 12 * time.Hour
	rows := []store.UEBAAlertRow{
		{AgentID: "agent-a", Title: "権限昇格の疑い", MITRETech: "T1068", CreatedAt: now.Add(-20 * time.Hour)},
		{AgentID: "agent-a", Title: "ログイン失敗の多発", MITRETech: "T1110", CreatedAt: now.Add(-3 * time.Hour)},
		{AgentID: "agent-b", Title: "不審なプロセス", MITRETech: "T1059", CreatedAt: now.Add(-1 * time.Hour)},
	}
	var gotTenant string
	var gotSince time.Time
	src := TenantUEBASource(func(_ context.Context, tenantID string, since time.Time) ([]store.UEBAAlertRow, error) {
		gotTenant, gotSince = tenantID, since
		return rows, nil
	}, half)

	top, err := src(context.Background(), "tenant-x", 20)
	if err != nil {
		t.Fatal(err)
	}
	if gotTenant != "tenant-x" {
		t.Errorf("行を読むテナントが %q（要求者の tenant-x のはず）", gotTenant)
	}
	// 遡る幅は起動時の作り直しと同じ（半減期の 3 倍）。
	if d := now.Sub(gotSince) - UEBAWarmUpWindow(half); d < -time.Minute || d > time.Minute {
		t.Errorf("遡る幅が %v（%v のはず）", now.Sub(gotSince), UEBAWarmUpWindow(half))
	}

	// detection のライブ経路と同じ呼び出しで作った点数と一致すること。
	live := ml.NewUEBAScorer()
	live.SetHalfLife(half)
	for _, r := range rows {
		live.UpdateProfileAt(r.AgentID, "agent", uebaRiskFeatures(r.MITRETech, r.Title, r.CreatedAt), r.CreatedAt)
	}
	if len(top) != 2 {
		t.Fatalf("エンティティが %d 件（2 件のはず）: %+v", len(top), top)
	}
	for _, p := range top {
		if want := live.GetRiskScore(p.EntityID); math.Abs(p.RiskScore-want) > 0.01 {
			t.Errorf("%s: %.4f（detection と同じ作り方なら %.4f）", p.EntityID, p.RiskScore, want)
		}
	}
	if top[0].RiskScore < top[1].RiskScore {
		t.Errorf("高い順になっていない: %+v", top)
	}

	// 上限 n を守る。
	one, _ := src(context.Background(), "tenant-x", 1)
	if len(one) != 1 {
		t.Errorf("n=1 で %d 件", len(one))
	}
}
