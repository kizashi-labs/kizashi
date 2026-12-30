package handlers

import (
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/agentstatus"
	"github.com/edr-platform/server/internal/alertstatus"
)

// OpsReportHandler builds the operational report data for the frontend.
type OpsReportHandler struct {
	Pool *pgxpool.Pool

	// PlatformTenantID は運用者のテナント。付録のバックアップの状態を運用者にだけ
	// 返すのに使う（空なら誰にも返さない）。
	PlatformTenantID string
}

func NewOpsReportHandler(pool *pgxpool.Pool) *OpsReportHandler {
	return &OpsReportHandler{Pool: pool}
}

// opsReportMaxRange は 1 回のレポートで集計する期間の上限（うるう年の 1 年）。
// 終わりは「その日の 23:59:59.999」で届くので、夏時間のぶんも含めて 1 日の余裕を持つ。
const opsReportMaxRange = 367 * 24 * time.Hour

// opsReportPeriod は集計する期間を読む。?from と ?to（RFC3339、両端を含む）が
// 優先で、無い側は ?days（既定 30 日）で補う。読めない・逆順・長すぎる期間は
// 400 を返して false を報告する —— 黙って別の期間で集計すると、画面の見出しと
// 数字が食い違う。
func opsReportPeriod(c *gin.Context) (from, to time.Time, ok bool) {
	days, _ := strconv.Atoi(c.DefaultQuery("days", "30"))
	if days < 1 || days > 365 {
		days = 30
	}
	fromParam, toParam, ok := timeRangeParams(c)
	if !ok {
		return from, to, false
	}
	to = time.Now()
	if toParam != nil {
		to = *toParam
	}
	from = to.AddDate(0, 0, -days)
	if fromParam != nil {
		from = *fromParam
	}
	if from.After(to) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "開始日時は終了日時より前にしてください"})
		return from, to, false
	}
	if to.Sub(from) > opsReportMaxRange {
		c.JSON(http.StatusBadRequest, gin.H{"error": "期間は 1 年以内で指定してください"})
		return from, to, false
	}
	return from, to, true
}

// GetReport returns a full operational report payload.
// GET /api/v1/reports/ops-report?from=<RFC3339>&to=<RFC3339>
// GET /api/v1/reports/ops-report?days=30
//
// 期間で絞るのはアラート・インシデント・MTTR・新規 IOC・Webhook の配信。端末の状態・
// コンプライアンス・評価・推奨は、期間によらず生成した時点の値。
func (h *OpsReportHandler) GetReport(c *gin.Context) {
	from, to, ok := opsReportPeriod(c)
	if !ok {
		return
	}
	ctx := c.Request.Context()

	// ── Agents ──────────────────────────────────────────────────────────────
	var totalAgents, onlineAgents, offlineAgents, quarantineAgents int
	if h.Pool != nil {
		// 退役した端末（'inactive' と 'deleted'）は数えない。以前は分母に入れて
		// いたので、カバレッジが実際より低く、'inactive' は「オフライン」に、
		// 'deleted' は「未応答」に出ていた。端末の一覧と付録の台数も退役を除く。
		//
		// 'quarantine' は agents_status_check に存在しない値で、この FILTER は
		// 常に 0 を返していた。隔離状態の正しい値は 'isolated'。
		if !ReadOK(c, h.Pool.QueryRow(ctx, `
				SELECT
					COUNT(*),
					COUNT(*) FILTER (WHERE status = 'online'),
					COUNT(*) FILTER (WHERE status = 'offline'),
					COUNT(*) FILTER (WHERE status = 'isolated')
				FROM agents
				WHERE `+agentstatus.NotGoneSQL).Scan(&totalAgents, &onlineAgents, &offlineAgents, &quarantineAgents)) {
			return
		}
	}
	unreachable := totalAgents - onlineAgents - offlineAgents - quarantineAgents
	if unreachable < 0 {
		unreachable = 0
	}
	// 端末が 1 台も無いときの割合は 0% ではなく「無い」（null）。
	agentCoveragePct := 0.0
	var agentCoverage *float64
	if totalAgents > 0 {
		agentCoveragePct = math.Round(float64(onlineAgents)/float64(totalAgents)*1000) / 10
		agentCoverage = &agentCoveragePct
	}

	// ── Alerts ──────────────────────────────────────────────────────────────
	var totalAlerts, criticalAlerts, highAlerts, mediumAlerts, lowAlerts int
	var resolvedCritical, resolvedHigh, resolvedMedium, resolvedLow int
	var pendingCritical, pendingHigh, pendingMedium, pendingLow int
	if h.Pool != nil {
		// 重複排除で統合した写し（merged_into）は数えない。統合は作られてすぐ
		// status='resolved' になるので、以前は「解決済み」の大半が写しだった
		// （検証環境の直近 30 日で resolved の 99.9%）。解決は人の解決だけ、
		// 未解決は閉じていないもの（以前は 件数−解決 で、誤検知と自動クローズも
		// 未解決に数えていた）。
		if !ReadOK(c, h.Pool.QueryRow(ctx, `
				SELECT
					COUNT(*),
					COUNT(*) FILTER (WHERE severity >= 9),
					COUNT(*) FILTER (WHERE severity BETWEEN 7 AND 8),
					COUNT(*) FILTER (WHERE severity BETWEEN 4 AND 6),
					COUNT(*) FILTER (WHERE severity BETWEEN 1 AND 3),
					COUNT(*) FILTER (WHERE severity >= 9 AND status IN (`+alertstatus.HumanResolvedSQL+`) AND merged_into IS NULL),
					COUNT(*) FILTER (WHERE severity BETWEEN 7 AND 8 AND status IN (`+alertstatus.HumanResolvedSQL+`) AND merged_into IS NULL),
					COUNT(*) FILTER (WHERE severity BETWEEN 4 AND 6 AND status IN (`+alertstatus.HumanResolvedSQL+`) AND merged_into IS NULL),
					COUNT(*) FILTER (WHERE severity BETWEEN 1 AND 3 AND status IN (`+alertstatus.HumanResolvedSQL+`) AND merged_into IS NULL),
					COUNT(*) FILTER (WHERE severity >= 9 AND status NOT IN (`+alertstatus.ClosedSQL+`)),
					COUNT(*) FILTER (WHERE severity BETWEEN 7 AND 8 AND status NOT IN (`+alertstatus.ClosedSQL+`)),
					COUNT(*) FILTER (WHERE severity BETWEEN 4 AND 6 AND status NOT IN (`+alertstatus.ClosedSQL+`)),
					COUNT(*) FILTER (WHERE severity BETWEEN 1 AND 3 AND status NOT IN (`+alertstatus.ClosedSQL+`))
				FROM alerts
				WHERE created_at >= $1 AND created_at <= $2 AND merged_into IS NULL`, from, to).
			Scan(&totalAlerts, &criticalAlerts, &highAlerts, &mediumAlerts, &lowAlerts,
				&resolvedCritical, &resolvedHigh, &resolvedMedium, &resolvedLow,
				&pendingCritical, &pendingHigh, &pendingMedium, &pendingLow)) {
			return
		}
	}

	alertStats := []gin.H{
		{
			"severity": "Critical (9-10)",
			"count":    criticalAlerts,
			"resolved": resolvedCritical,
			"pending":  pendingCritical,
		},
		{
			"severity": "High (7-8)",
			"count":    highAlerts,
			"resolved": resolvedHigh,
			"pending":  pendingHigh,
		},
		{
			"severity": "Medium (4-6)",
			"count":    mediumAlerts,
			"resolved": resolvedMedium,
			"pending":  pendingMedium,
		},
		{
			"severity": "Low (1-3)",
			"count":    lowAlerts,
			"resolved": resolvedLow,
			"pending":  pendingLow,
		},
	}

	// ── Incidents ────────────────────────────────────────────────────────────
	var openIncidents, resolvedIncidents int
	type incRow struct {
		id, title, severity, status, createdAt string
		mttrMinutes                            *int
	}
	var incidents []incRow

	if h.Pool != nil {
		if !ReadOK(c, h.Pool.QueryRow(ctx, `
				SELECT
					COUNT(*) FILTER (WHERE status NOT IN (`+alertstatus.IncidentClosedSQL+`)),
					COUNT(*) FILTER (WHERE status IN (`+alertstatus.IncidentClosedSQL+`))
				FROM incidents
				WHERE created_at >= $1 AND created_at <= $2`, from, to).
			Scan(&openIncidents, &resolvedIncidents)) {
			return
		}

		rows, err := h.Pool.Query(ctx, `
			SELECT
				id::text,
				title,
				CASE
					WHEN severity >= 9 THEN 'critical'
					WHEN severity >= 7 THEN 'high'
					WHEN severity >= 4 THEN 'medium'
					ELSE 'low'
				END,
				status,
				-- 日付だけを UTC で返すと、日本の朝に起きたものが前日（期間の外）に見える。
				to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
				CASE WHEN resolved_at IS NOT NULL
					THEN EXTRACT(EPOCH FROM (resolved_at - created_at))::int / 60
					ELSE NULL
				END
			FROM incidents
			WHERE created_at >= $1 AND created_at <= $2
			ORDER BY severity DESC, created_at DESC
			LIMIT 20`, from, to)
		if err == nil {
			for rows.Next() {
				var r incRow
				if rows.Scan(&r.id, &r.title, &r.severity, &r.status, &r.createdAt, &r.mttrMinutes) == nil {
					incidents = append(incidents, r)
				}
			}
			if err := rows.Err(); err != nil {
				slog.Warn("GetReport: rows の読み取りが途中で終わりました。この区画は不完全です", "error", err)
			}
			rows.Close()
		}
	}

	// ── MTTR ─────────────────────────────────────────────────────────────────
	// 期間内に人が解決したアラートが無ければ null。以前は 0 に置き換えていたので、
	// 測れていないときに「0分」（一瞬で直した）と読めた。
	var mttrMinutes *int
	if h.Pool != nil {
		if !ReadOK(c, h.Pool.QueryRow(ctx, `
				SELECT FLOOR(AVG(EXTRACT(EPOCH FROM (updated_at - created_at))/60))::int
				FROM alerts
				WHERE status IN (`+alertstatus.HumanResolvedSQL+`) AND merged_into IS NULL
				  AND created_at >= $1 AND created_at <= $2`, from, to).Scan(&mttrMinutes)) {
			return
		}
	}

	// ── Offline agents ────────────────────────────────────────────────────────
	type offlineAgent struct {
		hostname string
		lastSeen string
	}
	var offlineAgentList []offlineAgent
	if h.Pool != nil {
		rows, err := h.Pool.Query(ctx, `
			SELECT hostname, to_char(last_seen, 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
			FROM agents
			-- 上の offlineAgents 集計と同じ語彙に揃える。片方だけ 'inactive' を
			-- 含めると「N台オフライン」と一覧の件数が食い違う。
			WHERE status = 'offline'
			ORDER BY last_seen DESC
			LIMIT 20`)
		if err == nil {
			for rows.Next() {
				var a offlineAgent
				if rows.Scan(&a.hostname, &a.lastSeen) == nil {
					offlineAgentList = append(offlineAgentList, a)
				}
			}
			if err := rows.Err(); err != nil {
				slog.Warn("GetReport: rows の読み取りが途中で終わりました。この区画は不完全です", "error", err)
			}
			rows.Close()
		}
	}

	// ── Threat Intel ──────────────────────────────────────────────────────────
	var iocCount, newThreats int
	if h.Pool != nil {
		if !ReadOK(c, h.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM ioc_entries WHERE is_active`).Scan(&iocCount)) {
			return
		}
		if !ReadOK(c, h.Pool.QueryRow(ctx, `
				SELECT COUNT(*) FROM ioc_entries
				WHERE created_at >= $1 AND created_at <= $2`, from, to).Scan(&newThreats)) {
			return
		}
	}
	// 「ブロック済み IOC」の出どころは無い。以前は解決済みの critical と high の
	// アラート数（しかも大半が重複排除の写し）を IOC のブロック数として出していた。
	// 測れないので null を返し、画面は「—」を出す。
	var blockedCount *int

	// ── Compliance ────────────────────────────────────────────────────────────
	var enabledRules, totalRules int
	var openCritical int
	var criticalVulns, highVulns int
	var totalIOC2 int
	if h.Pool != nil {
		if !ReadOK(c, h.Pool.QueryRow(ctx, `SELECT COUNT(*), COUNT(*) FILTER (WHERE enabled) FROM rules`).
			Scan(&totalRules, &enabledRules)) {
			return
		}
		// 未解決のクリティカルは重大度 9 以上（以前は 4 以上で、中も「クリティカル」に数えて
		// 姿勢の評価と推奨の文に出していた）。
		if !ReadOK(c, h.Pool.QueryRow(ctx, `
				SELECT COUNT(*) FROM alerts
				WHERE severity >= 9 AND status NOT IN (`+alertstatus.ClosedSQL+`)`).Scan(&openCritical)) {
			return
		}
		if !ReadOK(c, h.Pool.QueryRow(ctx, `
				SELECT
					COUNT(*) FILTER (WHERE severity='critical' AND status='open'),
					COUNT(*) FILTER (WHERE severity='high' AND status='open')
				FROM vulnerabilities`).Scan(&criticalVulns, &highVulns)) {
			return
		}
		if !ReadOK(c, h.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM ioc_entries WHERE is_active`).Scan(&totalIOC2)) {
			return
		}
	}

	// ── Appendix ──────────────────────────────────────────────────────────────
	var appendix *opsReportAppendix
	if h.Pool != nil {
		var err error
		appendix, err = loadOpsReportAppendix(ctx, h.Pool, c.GetString("tenant_id"),
			isPlatformOperatorAdmin(c, h.PlatformTenantID),
			opsRuleCount{Total: totalRules, Enabled: enabledRules}, from, to)
		if !ReadOK(c, err) {
			return
		}
	}

	clamp := func(v int) int {
		if v < 0 {
			return 0
		}
		if v > 100 {
			return 100
		}
		return v
	}
	ruleScore := 0
	if totalRules > 0 {
		ruleScore = clamp(enabledRules * 100 / totalRules)
	}
	agentScore := clamp(int(agentCoveragePct))

	critAlertScore := 100
	switch {
	case openCritical > 20:
		critAlertScore = 10
	case openCritical > 10:
		critAlertScore = 30
	case openCritical > 5:
		critAlertScore = 60
	case openCritical > 0:
		critAlertScore = 80
	}
	vulnScore := 100
	switch {
	case criticalVulns > 10:
		vulnScore = 10
	case criticalVulns > 5:
		vulnScore = 30
	case criticalVulns > 0:
		vulnScore = 60
	case highVulns > 20:
		vulnScore = 70
	case highVulns > 0:
		vulnScore = 85
	}
	iocScore := 0
	switch {
	case totalIOC2 >= 100:
		iocScore = 100
	case totalIOC2 >= 50:
		iocScore = 80
	case totalIOC2 >= 10:
		iocScore = 50
	case totalIOC2 > 0:
		iocScore = 20
	}

	cisScore := clamp((ruleScore + agentScore) / 2)
	nistScore := clamp((agentScore + ruleScore + critAlertScore) / 3)
	mitreScore := clamp((ruleScore + iocScore) / 2)
	isoScore := clamp((agentScore + vulnScore) / 2)

	complianceStatus := func(s int) string {
		if s >= 80 {
			return "良好"
		}
		return "要改善"
	}

	compliance := []gin.H{
		{
			"framework":       "CIS Benchmark",
			"score":           cisScore,
			"controls_passed": cisScore * 2,
			"controls_total":  200,
			"status":          complianceStatus(cisScore),
		},
		{
			"framework":       "NIST CSF",
			"score":           nistScore,
			"controls_passed": nistScore * 2,
			"controls_total":  200,
			"status":          complianceStatus(nistScore),
		},
		{
			"framework":       "MITRE ATT&CK",
			"score":           mitreScore,
			"controls_passed": mitreScore * 15 / 10,
			"controls_total":  150,
			"status":          complianceStatus(mitreScore),
		},
		{
			"framework":       "ISO 27001",
			"score":           isoScore,
			"controls_passed": isoScore,
			"controls_total":  100,
			"status":          complianceStatus(isoScore),
		},
	}

	// ── Posture grade ─────────────────────────────────────────────────────────
	overallScore := (cisScore + nistScore + mitreScore + isoScore) / 4
	postureGrade := func(s int) string {
		switch {
		case s >= 90:
			return "A+"
		case s >= 80:
			return "A"
		case s >= 75:
			return "B+"
		case s >= 65:
			return "B"
		case s >= 55:
			return "C+"
		case s >= 45:
			return "C"
		default:
			return "D"
		}
	}(overallScore)

	// ── Recommendations ───────────────────────────────────────────────────────
	var recommendations []string
	if offlineAgents > 0 {
		recommendations = append(recommendations,
			fmt.Sprintf("%d台のオフラインエージェントを調査し、再接続または再インストールを実施してください", offlineAgents))
	}
	if criticalVulns > 0 {
		recommendations = append(recommendations,
			fmt.Sprintf("クリティカル脆弱性 %d件に対して緊急パッチ適用を推奨します", criticalVulns))
	}
	if highVulns > 0 {
		recommendations = append(recommendations,
			fmt.Sprintf("高リスク脆弱性 %d件のパッチ適用計画を策定してください", highVulns))
	}
	if openCritical > 0 {
		recommendations = append(recommendations,
			fmt.Sprintf("未解決のクリティカルアラート %d件を優先的に対応してください", openCritical))
	}
	if ruleScore < 80 {
		recommendations = append(recommendations, "検知ルールの有効化率が低下しています。無効ルールの見直しを推奨します")
	}
	if nistScore < 70 {
		recommendations = append(recommendations, "NIST CSFスコア向上のため、ネットワーク監視ルールの見直しを実施してください")
	}
	if mitreScore < 60 {
		recommendations = append(recommendations, "MITRE ATT&CK カバレッジ向上のため、脅威インテリジェンスの拡充を推奨します")
	}
	if len(recommendations) == 0 {
		recommendations = append(recommendations, "現在、重大な推奨事項はありません。継続的な監視を維持してください")
	}

	// ── Build response ────────────────────────────────────────────────────────
	agentStatusList := []gin.H{
		{"status": "オンライン", "count": onlineAgents},
		{"status": "オフライン", "count": offlineAgents},
		{"status": "未応答", "count": unreachable},
		{"status": "隔離", "count": quarantineAgents},
	}

	offlineOut := make([]gin.H, 0, len(offlineAgentList))
	for _, a := range offlineAgentList {
		offlineOut = append(offlineOut, gin.H{"hostname": a.hostname, "last_seen": a.lastSeen})
	}

	incidentsOut := make([]gin.H, 0, len(incidents))
	for _, r := range incidents {
		incidentsOut = append(incidentsOut, gin.H{
			"id":           r.id,
			"title":        r.title,
			"severity":     r.severity,
			"status":       r.status,
			"created_at":   r.createdAt,
			"mttr_minutes": r.mttrMinutes,
		})
	}

	c.JSON(http.StatusOK, gin.H{
		"metrics": gin.H{
			"total_incidents":    openIncidents + resolvedIncidents,
			"critical_alerts":    criticalAlerts,
			"agent_coverage_pct": agentCoverage,
			"open_incidents":     openIncidents,
			"resolved_incidents": resolvedIncidents,
			"mttr_minutes":       mttrMinutes,
			"posture_grade":      postureGrade,
		},
		"alert_stats":    alertStats,
		"incidents":      incidentsOut,
		"agent_statuses": agentStatusList,
		"offline_agents": offlineOut,
		"threat_intel": gin.H{
			"ioc_count":   iocCount,
			"new_threats": newThreats,
			"blocked":     blockedCount,
		},
		"compliance":      compliance,
		"recommendations": recommendations,
		"appendix":        appendix,
	})
}
