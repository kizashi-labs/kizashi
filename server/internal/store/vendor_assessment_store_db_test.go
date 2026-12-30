package store_test

import (
	"context"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/store"
)

// ベンダー評価を**実際の DB で**確かめます。
//
// 見るのは「経路が在るか」ではなく、
//   - 入れた値がそのまま出るか（列名の綴り違いはここでしか出ない）
//   - ベンダー名が同じなら行が増えないこと
//   - `scores` に採点セクションが往復すること
//   - CHECK が画面の語彙と一致していること
//
// `TEST_DATABASE_URL` が無ければ skip します —— **skip は緑ではありません。**

// 既定テナント（183 が作る）。テナントをまたがないことは handlers の
// `vendor_tenant_test.go` が見る。
const vendorTestTenant = "00000000-0000-0000-0000-000000000001"

func vendorPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL が無いので skip します（これは合格ではありません）")
	}
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)
	if _, err := pool.Exec(context.Background(),
		"TRUNCATE vendor_assessments, third_party_vendors, vendor_assessment_templates CASCADE"); err != nil {
		t.Fatalf("truncate（migration 098 と 474 が当たっていますか）: %v", err)
	}
	return pool
}

func sampleSections() []store.ScoringSection {
	return []store.ScoringSection{{
		ID: "sec-1", Label: "セキュリティ機能", Weight: 0.4,
		Criteria: []store.ScoringCriterion{
			{ID: "c1", Label: "検知能力", Score: 4, Notes: "良好"},
			{ID: "c2", Label: "対応能力", Score: 3, Notes: ""},
		},
	}}
}

func TestVendorAssessmentRoundTrips(t *testing.T) {
	ctx := context.Background()
	s := store.NewVendorAssessmentStore(vendorPool(t))

	rec := "conditional"
	in := store.AssessmentInput{
		VendorName: "Acme Security", Category: "EDR",
		ProductName: "Falcon Insight", Version: "7.2",
		UseCase: "次世代EDR導入", Status: "in_progress",
		RiskRating: "medium", Recommendation: &rec,
		Conditions: "SOC2 の提出を条件とする", FinalApprover: "CISO",
		Findings: "ログ保持期間が短い", IdentifiedRisks: []string{"ログ保持90日"},
		ScoringSections: sampleSections(), OverallScore: 72,
	}
	created, err := s.Create(ctx, vendorTestTenant, in, "")
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	if created.VendorName != in.VendorName || created.ProductName != in.ProductName ||
		created.Version != in.Version || created.UseCase != in.UseCase ||
		created.Conditions != in.Conditions || created.FinalApprover != in.FinalApprover ||
		created.Findings != in.Findings || created.OverallScore != in.OverallScore {
		t.Errorf("入れた値と違うものが返りました: %+v", created)
	}
	if created.Recommendation == nil || *created.Recommendation != rec {
		t.Errorf("recommendation が %v です", created.Recommendation)
	}
	if len(created.IdentifiedRisks) != 1 || created.IdentifiedRisks[0] != "ログ保持90日" {
		t.Errorf("identified_risks が %v です", created.IdentifiedRisks)
	}
	// **採点セクションが往復すること。** ここが落ちると、評価の中身が
	// 保存されないまま「保存しました」になる。
	if len(created.ScoringSections) != 1 || len(created.ScoringSections[0].Criteria) != 2 {
		t.Fatalf("scoring_sections が往復していません: %+v", created.ScoringSections)
	}
	if created.ScoringSections[0].Criteria[0].Label != "検知能力" {
		t.Errorf("criteria の中身が違います: %+v", created.ScoringSections[0])
	}
}

// **同じベンダー名で 2 件作っても、ベンダーの行は増えないこと。**
// 増えると、同じ会社が一覧に何行も並ぶ。
func TestSameVendorNameReusesTheVendorRow(t *testing.T) {
	ctx := context.Background()
	pool := vendorPool(t)
	s := store.NewVendorAssessmentStore(pool)

	for _, product := range []string{"製品A", "製品B"} {
		if _, err := s.Create(ctx, vendorTestTenant, store.AssessmentInput{
			VendorName: "Acme Security", Category: "EDR",
			ProductName: product, Status: "draft", RiskRating: "low",
		}, ""); err != nil {
			t.Fatalf("create %s: %v", product, err)
		}
	}

	var vendors int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM third_party_vendors`).Scan(&vendors); err != nil {
		t.Fatalf("count: %v", err)
	}
	if vendors != 1 {
		t.Errorf("ベンダーが %d 行あります。名前が同じなら 1 行の約束です", vendors)
	}

	list, err := s.List(ctx, vendorTestTenant)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list) != 2 {
		t.Errorf("評価案件が %d 件です（2 件のはず）", len(list))
	}
}

// 更新と削除。**存在しない id で found=true を返さないこと。**
func TestVendorAssessmentUpdateAndDelete(t *testing.T) {
	ctx := context.Background()
	s := store.NewVendorAssessmentStore(vendorPool(t))

	created, err := s.Create(ctx, vendorTestTenant, store.AssessmentInput{
		VendorName: "Acme", Category: "EDR", ProductName: "P",
		Status: "draft", RiskRating: "low",
	}, "")
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	updated, found, err := s.Update(ctx, vendorTestTenant, created.ID, store.AssessmentInput{
		ProductName: "P2", Status: "approved", RiskRating: "high",
		OverallScore: 88, ScoringSections: sampleSections(),
	})
	if err != nil || !found {
		t.Fatalf("update: found=%v err=%v", found, err)
	}
	if updated.ProductName != "P2" || updated.Status != "approved" ||
		updated.RiskRating != "high" || updated.OverallScore != 88 {
		t.Errorf("更新が反映されていません: %+v", updated)
	}

	missing := "00000000-0000-0000-0000-000000000000"
	if _, found, err := s.Update(ctx, vendorTestTenant, missing, store.AssessmentInput{
		Status: "draft", RiskRating: "low",
	}); err != nil || found {
		t.Errorf("存在しない id の更新が found=%v err=%v を返しました", found, err)
	}
	if found, err := s.Delete(ctx, vendorTestTenant, missing); err != nil || found {
		t.Errorf("存在しない id の削除が found=%v err=%v を返しました", found, err)
	}

	if found, err := s.Delete(ctx, vendorTestTenant, created.ID); err != nil || !found {
		t.Errorf("削除できません: found=%v err=%v", found, err)
	}
}

// テンプレートの設問数は**数えて返すこと**。別列に持つと、sections を
// 直したのに件数だけ古いままになる。
func TestTemplateQuestionCountIsCounted(t *testing.T) {
	ctx := context.Background()
	pool := vendorPool(t)
	s := store.NewVendorAssessmentStore(pool)

	if _, err := pool.Exec(ctx, `
		INSERT INTO vendor_assessment_templates (template_name, category, sections, built_in)
		VALUES ($1, $2, $3::jsonb, TRUE)`,
		"EDR 標準", "EDR",
		`[{"id":"s1","label":"機能","weight":0.5,"criteria":[
		   {"id":"c1","label":"検知","score":0,"notes":""},
		   {"id":"c2","label":"対応","score":0,"notes":""},
		   {"id":"c3","label":"運用","score":0,"notes":""}]}]`); err != nil {
		t.Fatalf("insert: %v", err)
	}

	list, err := s.ListTemplates(ctx)
	if err != nil {
		t.Fatalf("list templates: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("テンプレートが %d 件です", len(list))
	}
	if list[0].QuestionCount != 3 {
		t.Errorf("question_count が %d です（criteria は 3 つ）", list[0].QuestionCount)
	}
	if !list[0].BuiltIn {
		t.Error("built_in が落ちています")
	}
}

// **CHECK が画面の語彙と一致していること。** サーバが受けても DB が
// 弾く値があると、画面には「保存に失敗しました」としか出ない。
func TestStatusAndRatingVocabularyMatchesTheConsole(t *testing.T) {
	ctx := context.Background()
	s := store.NewVendorAssessmentStore(vendorPool(t))

	for _, st := range []string{"draft", "in_progress", "completed", "rejected", "approved"} {
		if _, err := s.Create(ctx, vendorTestTenant, store.AssessmentInput{
			VendorName: "V-" + st, ProductName: "P", Category: "Other",
			Status: st, RiskRating: "low",
		}, ""); err != nil {
			t.Errorf("status %q を保存できません: %v", st, err)
		}
	}
	for _, r := range []string{"low", "medium", "high", "critical"} {
		if _, err := s.Create(ctx, vendorTestTenant, store.AssessmentInput{
			VendorName: "R-" + r, ProductName: "P", Category: "Other",
			Status: "draft", RiskRating: r,
		}, ""); err != nil {
			t.Errorf("risk_rating %q を保存できません: %v", r, err)
		}
	}
	// 語彙の外は弾かれること。**弾かないなら CHECK が効いていない。**
	if _, err := s.Create(ctx, vendorTestTenant, store.AssessmentInput{
		VendorName: "X", ProductName: "P", Category: "Other",
		Status: "bogus", RiskRating: "low",
	}, ""); err == nil {
		t.Error("status='bogus' が保存できました。CHECK が効いていません")
	}
}
