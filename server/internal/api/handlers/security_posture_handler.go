package handlers

import (
	"context"
	"math"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/agentstatus"
	"github.com/edr-platform/server/internal/alertstatus"
)

// SecurityPostureHandler は総合スコアとその材料を返す。
//
//	GET /api/v1/security-posture          経営ダッシュボード
//	GET /api/v1/security-posture/summary  セキュリティ態勢
//
// ★**点は 1 か所（postureScore）で計算する。** 以前は 2 つの口が別々の式を持ち、
// 同じ製品の「総合スコア」が画面によって違っていた。summary のほうは、5 分野の
// すべてに総合点をそのまま入れ、30 日分の推移も同じ点を 30 回並べ、測っていない
// カバレッジ 6 項目を 0 で返していた。測れないものは返さない。
type SecurityPostureHandler struct {
	pool *pgxpool.Pool
}

// NewSecurityPostureHandler は SecurityPostureHandler を作る。
func NewSecurityPostureHandler(pool *pgxpool.Pool) *SecurityPostureHandler {
	return &SecurityPostureHandler{pool: pool}
}

// postureDeduction は減点の内訳 1 件。Count は材料の実測値
// （アラートの件数、オンラインの割合、オフラインの台数）。
type postureDeduction struct {
	Key    string `json:"key"`
	Count  int    `json:"count"`
	Points int    `json:"points"`
}

type postureResult struct {
	Score        int
	Grade        string
	RiskLevel    string
	Deductions   []postureDeduction
	AgentsTotal  int
	AgentsOnline int
}

// postureScore は 100 点からの減点で総合スコアを出す。
func (h *SecurityPostureHandler) postureScore(ctx context.Context) (*postureResult, error) {
	r := &postureResult{Deductions: []postureDeduction{}}

	// 退役した端末のアラートは減点しない。一覧（findings）と端末の割合からも外している。
	var critical, high int
	if err := h.pool.QueryRow(ctx, `
		SELECT COUNT(*) FILTER (WHERE al.severity >= 9),
		       COUNT(*) FILTER (WHERE al.severity < 9)
		FROM alerts al
		WHERE al.severity >= 7 AND al.created_at > NOW() - INTERVAL '7 days'
		  AND al.status IN (`+alertstatus.ActiveSQL+`)
		  AND `+agentstatus.AlertNotOfGoneAgentSQL).Scan(&critical, &high); err != nil {
		return nil, err
	}
	// 退役した端末は、分母にもオフラインにも数えない（Ops レポートと同じ）。
	var offline int
	if err := h.pool.QueryRow(ctx, `
		SELECT COUNT(*),
		       COUNT(*) FILTER (WHERE status = 'online'),
		       COUNT(*) FILTER (WHERE status = 'offline')
		FROM agents WHERE `+agentstatus.NotGoneSQL).Scan(&r.AgentsTotal, &r.AgentsOnline, &offline); err != nil {
		return nil, err
	}

	deduct := func(key string, count, points int) {
		if points > 0 {
			r.Deductions = append(r.Deductions, postureDeduction{Key: key, Count: count, Points: points})
		}
	}
	deduct("critical_alerts_7d", critical, min(critical*5, 30))
	deduct("high_alerts_7d", high, min(high*2, 15))
	if r.AgentsTotal > 0 {
		coverage := r.AgentsOnline * 100 / r.AgentsTotal
		switch {
		case coverage < 80:
			deduct("agent_coverage", coverage, 20)
		case coverage < 90:
			deduct("agent_coverage", coverage, 10)
		}
	}
	if offline > 5 {
		deduct("offline_agents", offline, 5)
	}

	r.Score = 100
	for _, d := range r.Deductions {
		r.Score -= d.Points
	}
	switch {
	case r.Score < 50:
		r.Grade, r.RiskLevel = "D", "high"
	case r.Score < 65:
		r.Grade, r.RiskLevel = "C", "high"
	case r.Score < 80:
		r.Grade, r.RiskLevel = "B", "medium"
	default:
		r.Grade, r.RiskLevel = "A", "low"
	}
	return r, nil
}

// score は点を計算し、できなければ応答まで書く。
func (h *SecurityPostureHandler) score(c *gin.Context) (*postureResult, bool) {
	if h.pool == nil {
		// 以前は DB が無いと満点の 100・A を返していた。
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "database unavailable"})
		return nil, false
	}
	r, err := h.postureScore(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": dbErrMsg(err)})
		return nil, false
	}
	return r, true
}

// GetScore は総合スコアだけを返す。
func (h *SecurityPostureHandler) GetScore(c *gin.Context) {
	r, ok := h.score(c)
	if !ok {
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"score":        r.Score,
		"grade":        r.Grade,
		"trend":        0,
		"risk_level":   r.RiskLevel,
		"categories":   []any{},
		"last_updated": time.Now().UTC().Format(time.RFC3339),
	})
}

type postureFinding struct {
	Title          string    `json:"title"`
	Severity       int       `json:"severity"`
	AlertCount     int       `json:"alert_count"`
	AffectedAssets int       `json:"affected_assets"`
	OldestAt       time.Time `json:"oldest_at"`
}

type postureCompliancePoint struct {
	Date  string `json:"date"`
	Score int    `json:"score"`
}

type postureFramework struct {
	Framework  string                   `json:"framework"`
	Score      int                      `json:"score"`
	MeasuredAt time.Time                `json:"measured_at"`
	History    []postureCompliancePoint `json:"history"`
}

// GetSummary は総合スコアと、その内訳・カバレッジ・未対応の重大アラート・
// 準拠スコアの推移を返す。どれも測った値で、測れないときは null か空。
func (h *SecurityPostureHandler) GetSummary(c *gin.Context) {
	tenantID, ok := TenantOrAbort(c)
	if !ok {
		return
	}
	r, ok := h.score(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()

	var usersTotal, usersMFA int
	if !ReadOK(c, h.pool.QueryRow(ctx, `
		SELECT COUNT(*), COUNT(*) FILTER (WHERE mfa_enabled)
		FROM users WHERE tenant_id = $1::uuid AND is_active`, tenantID).Scan(&usersTotal, &usersMFA)) {
		return
	}
	findings, err := h.findings(ctx)
	if !ReadOK(c, err) {
		return
	}
	compliance, err := h.compliance(ctx, tenantID)
	if !ReadOK(c, err) {
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"overall_score": r.Score,
		"grade":         r.Grade,
		"risk_level":    r.RiskLevel,
		"deductions":    r.Deductions,
		"coverage": gin.H{
			"agents_total":  r.AgentsTotal,
			"agents_online": r.AgentsOnline,
			"agent_pct":     pctOrNil(r.AgentsOnline, r.AgentsTotal),
			"users_total":   usersTotal,
			"users_mfa":     usersMFA,
			"mfa_pct":       pctOrNil(usersMFA, usersTotal),
		},
		"critical_findings": findings,
		"compliance":        compliance,
		"last_updated":      time.Now().UTC().Format(time.RFC3339),
	})
}

// pctOrNil は割合。対象が 1 つも無ければ 0% ではなく「無い」。
func pctOrNil(n, total int) *float64 {
	if total == 0 {
		return nil
	}
	v := math.Round(float64(n)*1000/float64(total)) / 10
	return &v
}

// findings は、いま閉じていない重大（9 以上）のアラートを種類ごとにまとめた上位 5 件。
func (h *SecurityPostureHandler) findings(ctx context.Context) ([]postureFinding, error) {
	out := []postureFinding{}
	rows, err := h.pool.Query(ctx, `
		SELECT al.title, MAX(al.severity), COUNT(*), COUNT(DISTINCT al.agent_id), MIN(al.created_at)
		FROM alerts al
		WHERE al.severity >= 9 AND al.merged_into IS NULL
		  AND al.status IN (`+alertstatus.ActiveSQL+`)
		  AND `+agentstatus.AlertNotOfGoneAgentSQL+`
		GROUP BY al.title
		ORDER BY MAX(al.severity) DESC, COUNT(DISTINCT al.agent_id) DESC, COUNT(*) DESC, al.title
		LIMIT 5`)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var f postureFinding
		if err := rows.Scan(&f.Title, &f.Severity, &f.AlertCount, &f.AffectedAssets, &f.OldestAt); err != nil {
			return out, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// compliance は、直近 30 日の準拠スコア（scheduler の ComplianceScorer が
// 書く実測の履歴）。1 日に何度か測るので、その日の最後の値を使う。
func (h *SecurityPostureHandler) compliance(ctx context.Context, tenantID string) ([]postureFramework, error) {
	out := []postureFramework{}
	rows, err := h.pool.Query(ctx, `
		SELECT DISTINCT ON (framework, day)
		       framework, to_char(calculated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day, score, calculated_at
		FROM compliance_score_history
		WHERE tenant_id = $1::uuid AND calculated_at > NOW() - INTERVAL '30 days'
		ORDER BY framework, day, calculated_at DESC`, tenantID)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var framework string
		var p postureCompliancePoint
		var at time.Time
		if err := rows.Scan(&framework, &p.Date, &p.Score, &at); err != nil {
			return out, err
		}
		if len(out) == 0 || out[len(out)-1].Framework != framework {
			out = append(out, postureFramework{Framework: framework})
		}
		last := &out[len(out)-1]
		last.Score, last.MeasuredAt = p.Score, at
		last.History = append(last.History, p)
	}
	return out, rows.Err()
}
