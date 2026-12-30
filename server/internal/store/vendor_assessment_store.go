package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ベンダー評価案件。
//
// 表は migration 098（`vendor_assessments` / `third_party_vendors`）、
// 画面が使う項目は migration 474 で足した。
//
// **画面の「新規評価案件を作成」は、サーバに何も送っていなかった。**
// React の状態にだけ足していたので、作った案件は再読込で消える ——
// 押した人には作成できたように見える形。
type VendorAssessmentStore struct {
	pool *pgxpool.Pool
}

func NewVendorAssessmentStore(pool *pgxpool.Pool) *VendorAssessmentStore {
	return &VendorAssessmentStore{pool: pool}
}

// ScoringSection は画面の採点セクション。中身は画面が決める形のまま
// `scores` JSONB に入れる。
type ScoringSection struct {
	ID       string             `json:"id"`
	Label    string             `json:"label"`
	Weight   float64            `json:"weight"`
	Criteria []ScoringCriterion `json:"criteria"`
}

type ScoringCriterion struct {
	ID    string  `json:"id"`
	Label string  `json:"label"`
	Score float64 `json:"score"`
	Notes string  `json:"notes"`
}

// VendorAssessment は 1 件の評価案件。
type VendorAssessment struct {
	ID              string           `json:"id"`
	VendorID        string           `json:"vendor_id"`
	VendorName      string           `json:"vendor_name"`
	Category        string           `json:"category"`
	Website         string           `json:"website"`
	ProductName     string           `json:"product_name"`
	Version         string           `json:"version"`
	UseCase         string           `json:"use_case"`
	Status          string           `json:"status"`
	Assessor        string           `json:"assessor"`
	SubmittedDate   *string          `json:"submitted_date"`
	OverallScore    int              `json:"overall_score"`
	RiskRating      string           `json:"risk_rating"`
	Recommendation  *string          `json:"recommendation"`
	Conditions      string           `json:"conditions"`
	FinalApprover   string           `json:"final_approver"`
	ApprovalDate    *string          `json:"approval_date"`
	Findings        string           `json:"findings"`
	IdentifiedRisks []string         `json:"identified_risks"`
	ScoringSections []ScoringSection `json:"scoring_sections"`
	TemplateID      *string          `json:"template_id"`

	// ベンダーの素性（third_party_vendors 側）。
	Certifications        []string `json:"certifications"`
	FoundingYear          int      `json:"founding_year"`
	Headquarters          string   `json:"headquarters"`
	AnnualRevenueEstimate string   `json:"annual_revenue_estimate"`
	PublicCompany         bool     `json:"public_company"`
}

const vendorAssessmentCols = `
	va.id::text, va.vendor_id::text,
	COALESCE(v.name, ''), COALESCE(v.category, 'Other'), COALESCE(v.website, ''),
	va.product_name, va.product_version, va.use_case, va.status,
	COALESCE(u.full_name, u.email, ''),
	va.assessed_at, va.overall_score, va.risk_rating, va.recommendation,
	va.conditions, va.final_approver, va.approval_date,
	COALESCE(va.findings, ''), va.identified_risks, va.scores, va.template_id::text,
	COALESCE(v.certifications, '{}'), COALESCE(v.founding_year, 0),
	COALESCE(v.headquarters, ''), COALESCE(v.annual_revenue_estimate, ''),
	COALESCE(v.public_company, FALSE)`

const vendorAssessmentFrom = `
	FROM vendor_assessments va
	LEFT JOIN third_party_vendors v ON v.id = va.vendor_id AND v.tenant_id = va.tenant_id
	LEFT JOIN users u ON u.id = va.assessor_id`

func scanVendorAssessment(row pgx.Row) (*VendorAssessment, error) {
	var a VendorAssessment
	var assessedAt time.Time
	var approvalDate *time.Time
	var risksRaw, scoresRaw []byte
	var templateID *string

	if err := row.Scan(
		&a.ID, &a.VendorID, &a.VendorName, &a.Category, &a.Website,
		&a.ProductName, &a.Version, &a.UseCase, &a.Status, &a.Assessor,
		&assessedAt, &a.OverallScore, &a.RiskRating, &a.Recommendation,
		&a.Conditions, &a.FinalApprover, &approvalDate,
		&a.Findings, &risksRaw, &scoresRaw, &templateID,
		&a.Certifications, &a.FoundingYear,
		&a.Headquarters, &a.AnnualRevenueEstimate, &a.PublicCompany,
	); err != nil {
		return nil, err
	}

	submitted := assessedAt.Format(time.RFC3339)
	a.SubmittedDate = &submitted
	if approvalDate != nil {
		v := approvalDate.Format("2006-01-02")
		a.ApprovalDate = &v
	}
	a.TemplateID = templateID

	a.IdentifiedRisks = []string{}
	if len(risksRaw) > 0 {
		// **読めない JSON を空配列に読み替えない。** 「リスクなし」と
		// 「壊れて読めない」が同じ表示になる。
		if err := json.Unmarshal(risksRaw, &a.IdentifiedRisks); err != nil {
			return nil, fmt.Errorf("identified_risks を読めません (id=%s): %w", a.ID, err)
		}
	}
	a.ScoringSections = []ScoringSection{}
	if len(scoresRaw) > 0 {
		// 098 の既定は `'{}'`（オブジェクト）で、配列として読めない行が
		// 既にありうる。**その 1 件で一覧ごと落とさない**ため、
		// ここだけは空扱いにする。
		_ = json.Unmarshal(scoresRaw, &a.ScoringSections)
	}
	if a.Certifications == nil {
		a.Certifications = []string{}
	}
	return &a, nil
}

// List returns the tenant's assessments, newest first.
func (s *VendorAssessmentStore) List(ctx context.Context, tenantID string) ([]VendorAssessment, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT`+vendorAssessmentCols+vendorAssessmentFrom+
			` WHERE va.tenant_id = $1::uuid ORDER BY va.assessed_at DESC LIMIT 500`, tenantID)
	if err != nil {
		return nil, fmt.Errorf("評価案件の一覧: %w", err)
	}
	defer rows.Close()

	out := []VendorAssessment{}
	for rows.Next() {
		a, err := scanVendorAssessment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("行の反復: %w", err)
	}
	return out, nil
}

// Get returns one assessment. 他テナントの id は「無い」と同じ（Update / Delete も）。
func (s *VendorAssessmentStore) Get(ctx context.Context, tenantID, id string) (*VendorAssessment, bool, error) {
	a, err := scanVendorAssessment(s.pool.QueryRow(ctx,
		`SELECT`+vendorAssessmentCols+vendorAssessmentFrom+` WHERE va.id = $1::uuid AND va.tenant_id = $2::uuid`, id, tenantID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("評価案件の取得: %w", err)
	}
	return a, true, nil
}

// AssessmentInput is what the console sends on create/update.
type AssessmentInput struct {
	VendorName      string
	Category        string
	ProductName     string
	Version         string
	UseCase         string
	Status          string
	RiskRating      string
	Recommendation  *string
	Conditions      string
	FinalApprover   string
	ApprovalDate    *string
	Findings        string
	IdentifiedRisks []string
	ScoringSections []ScoringSection
	TemplateID      *string
	OverallScore    int
}

// Create inserts an assessment, creating the vendor row if the name is new.
//
// **ベンダーを名前で引き当てる。** 画面はベンダー名を自由入力するので、
// 毎回別の行を作ると同じベンダーが何行にも増える。引き当てるのは自テナントの
// 行だけ —— 他テナントの同じ名前の行に載せると、評価が他社の取引先に付く。
func (s *VendorAssessmentStore) Create(ctx context.Context, tenantID string, in AssessmentInput, assessorID string) (*VendorAssessment, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("開始: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var vendorID string
	err = tx.QueryRow(ctx,
		`SELECT id::text FROM third_party_vendors
		  WHERE tenant_id = $2::uuid AND lower(name) = lower($1) LIMIT 1`,
		in.VendorName, tenantID).Scan(&vendorID)
	if errors.Is(err, pgx.ErrNoRows) {
		if err := tx.QueryRow(ctx,
			`INSERT INTO third_party_vendors (name, category, tenant_id) VALUES ($1, $2, $3::uuid) RETURNING id::text`,
			in.VendorName, in.Category, tenantID).Scan(&vendorID); err != nil {
			return nil, fmt.Errorf("ベンダーの作成: %w", err)
		}
	} else if err != nil {
		return nil, fmt.Errorf("ベンダーの照合: %w", err)
	}

	risks, sections, err := marshalAssessmentJSON(in)
	if err != nil {
		return nil, err
	}

	var assessor any
	if assessorID != "" {
		assessor = assessorID
	}

	var id string
	if err := tx.QueryRow(ctx, `
		INSERT INTO vendor_assessments
		  (vendor_id, assessor_id, product_name, product_version, use_case, status,
		   overall_score, risk_rating, recommendation, conditions, final_approver,
		   approval_date, findings, identified_risks, scores, template_id, tenant_id)
		VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, $9, $10, $11,
		        $12::date, $13, $14::jsonb, $15::jsonb, $16::uuid, $17::uuid)
		RETURNING id::text`,
		vendorID, assessor, in.ProductName, in.Version, in.UseCase, in.Status,
		in.OverallScore, in.RiskRating, in.Recommendation, in.Conditions,
		in.FinalApprover, in.ApprovalDate, in.Findings, risks, sections, in.TemplateID, tenantID,
	).Scan(&id); err != nil {
		return nil, fmt.Errorf("評価案件の作成: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("確定: %w", err)
	}
	a, _, err := s.Get(ctx, tenantID, id)
	return a, err
}

// Update replaces an assessment's editable fields.
func (s *VendorAssessmentStore) Update(ctx context.Context, tenantID, id string, in AssessmentInput) (*VendorAssessment, bool, error) {
	risks, sections, err := marshalAssessmentJSON(in)
	if err != nil {
		return nil, false, err
	}
	ct, err := s.pool.Exec(ctx, `
		UPDATE vendor_assessments SET
		  product_name = $2, product_version = $3, use_case = $4, status = $5,
		  overall_score = $6, risk_rating = $7, recommendation = $8,
		  conditions = $9, final_approver = $10, approval_date = $11::date,
		  findings = $12, identified_risks = $13::jsonb, scores = $14::jsonb,
		  updated_at = NOW()
		WHERE id = $1::uuid AND tenant_id = $15::uuid`,
		id, in.ProductName, in.Version, in.UseCase, in.Status,
		in.OverallScore, in.RiskRating, in.Recommendation, in.Conditions,
		in.FinalApprover, in.ApprovalDate, in.Findings, risks, sections, tenantID)
	if err != nil {
		return nil, false, fmt.Errorf("評価案件の更新: %w", err)
	}
	if ct.RowsAffected() == 0 {
		return nil, false, nil
	}
	a, found, err := s.Get(ctx, tenantID, id)
	return a, found, err
}

// Delete removes an assessment.
func (s *VendorAssessmentStore) Delete(ctx context.Context, tenantID, id string) (bool, error) {
	ct, err := s.pool.Exec(ctx, `DELETE FROM vendor_assessments WHERE id = $1::uuid AND tenant_id = $2::uuid`, id, tenantID)
	if err != nil {
		return false, fmt.Errorf("評価案件の削除: %w", err)
	}
	return ct.RowsAffected() > 0, nil
}

func marshalAssessmentJSON(in AssessmentInput) (string, string, error) {
	risks := in.IdentifiedRisks
	if risks == nil {
		risks = []string{}
	}
	sections := in.ScoringSections
	if sections == nil {
		sections = []ScoringSection{}
	}
	r, err := json.Marshal(risks)
	if err != nil {
		return "", "", fmt.Errorf("identified_risks の符号化: %w", err)
	}
	s, err := json.Marshal(sections)
	if err != nil {
		return "", "", fmt.Errorf("scoring_sections の符号化: %w", err)
	}
	return string(r), string(s), nil
}

// AssessmentTemplate は評価テンプレート。
type AssessmentTemplate struct {
	ID            string           `json:"id"`
	TemplateName  string           `json:"template_name"`
	Category      string           `json:"category"`
	Sections      []ScoringSection `json:"sections"`
	QuestionCount int              `json:"question_count"`
	BuiltIn       bool             `json:"built_in"`
	LastUpdated   string           `json:"last_updated"`
}

// ListTemplates returns the assessment templates.
func (s *VendorAssessmentStore) ListTemplates(ctx context.Context) ([]AssessmentTemplate, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, template_name, category, sections, built_in, updated_at
		FROM vendor_assessment_templates ORDER BY template_name`)
	if err != nil {
		return nil, fmt.Errorf("テンプレートの一覧: %w", err)
	}
	defer rows.Close()

	out := []AssessmentTemplate{}
	for rows.Next() {
		var t AssessmentTemplate
		var raw []byte
		var updated time.Time
		if err := rows.Scan(&t.ID, &t.TemplateName, &t.Category, &raw, &t.BuiltIn, &updated); err != nil {
			return nil, fmt.Errorf("テンプレートの走査: %w", err)
		}
		t.Sections = []ScoringSection{}
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &t.Sections); err != nil {
				return nil, fmt.Errorf("テンプレート %s の sections を読めません: %w", t.ID, err)
			}
		}
		// **設問数は数えて返す。** 別列に持つと、sections を直したのに
		// 件数だけ古いままになる。
		for _, sec := range t.Sections {
			t.QuestionCount += len(sec.Criteria)
		}
		t.LastUpdated = updated.Format(time.RFC3339)
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("行の反復: %w", err)
	}
	return out, nil
}
