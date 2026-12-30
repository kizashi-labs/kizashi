package ml

import (
	"context"
	"log/slog"
	"math"
	"net/http"

	"github.com/gin-gonic/gin"
)

// MLHandler exposes ML analytics via REST.
type MLHandler struct {
	engine *BehavioralEngine
	// ueba は /ml/ueba-scores の材料。要求者のテナントの点数を返す。
	ueba UEBASource
}

// UEBASource は tenantID の UEBA の点数（「いま」に減衰させたもの、高い順、
// 最大 n 件）を返す。
//
// 以前の /ml/ueba-scores は engine.UEBA（api の記憶上の 1 台）を読んでいた。
// api のその 1 台に材料を入れる経路は /ml/seed の合成データ（seed-user-001 …）
// だけで、実在しない利用者が「リスクの高いエンティティ」として画面に並んでいた。
// どのテナントの管理者が seed しても全テナントの画面が変わった。実データの点数は
// detection の記憶にあるが、2 レプリカで別々に持っていて再起動で消える。
// いまは要求ごとに、そのテナントのアラートから detection と同じ関数で作り直す
// （cmd/api が detection.RebuildUEBAScorer と store.UEBARowsForTenant で組む）。
type UEBASource func(ctx context.Context, tenantID string, n int) ([]UserProfile, error)

// SetUEBASource は /ml/ueba-scores の材料を決める。決めないと 503 を返す
// （engine.UEBA の合成データには戻らない）。
func (h *MLHandler) SetUEBASource(src UEBASource) { h.ueba = src }

// UEBASourceFn は SetUEBASource で決めた材料を返す（/ml/status が同じ材料で
// 数えるため）。決まっていなければ nil。
func (h *MLHandler) UEBASourceFn() UEBASource { return h.ueba }

// NewMLHandler creates a new MLHandler.
func NewMLHandler(engine *BehavioralEngine) *MLHandler {
	return &MLHandler{engine: engine}
}

// GetUEBAScores handles GET /api/v1/admin/ml/ueba-scores
func (h *MLHandler) GetUEBAScores(c *gin.Context) {
	tenantID := c.GetString("tenant_id")
	if tenantID == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":          "テナントを特定できないため、UEBA の点数は返せません",
			"tenant_missing": true,
		})
		return
	}
	if h.ueba == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "UEBA の点数の材料が設定されていません"})
		return
	}
	top, err := h.ueba(c.Request.Context(), tenantID, 20)
	if err != nil {
		slog.Error("ml: UEBA の点数を作れませんでした", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "UEBA の点数を作れませんでした"})
		return
	}
	// 件数は既存の契約どおり整数で返します。内部の実効件数は減衰で小数に
	// なりますが（UserProfile のコメント参照）、画面は「件数」として読むので
	// 四捨五入します。減衰の有無は risk_score 側に出ます。
	type Score struct {
		EntityID       string  `json:"entity_id"`
		EntityType     string  `json:"entity_type"`
		RiskScore      float64 `json:"risk_score"`
		AlertCount     int     `json:"alert_count"`
		FailedLogins   int     `json:"failed_logins"`
		DataTransferGB float64 `json:"data_transfer_gb"`
	}
	scores := make([]Score, len(top))
	for i, p := range top {
		scores[i] = Score{
			EntityID:       p.EntityID,
			EntityType:     p.EntityType,
			RiskScore:      p.RiskScore,
			AlertCount:     int(math.Round(p.AlertCount)),
			FailedLogins:   int(math.Round(p.FailedLogins)),
			DataTransferGB: p.DataTransferGB,
		}
	}
	c.JSON(http.StatusOK, gin.H{"scores": scores, "total": len(scores)})
}

// AnalyzeProcessLineage handles POST /api/v1/admin/ml/analyze-lineage
func (h *MLHandler) AnalyzeProcessLineage(c *gin.Context) {
	var req struct {
		AgentID    string `json:"agent_id"`
		ParentProc string `json:"parent_process" binding:"required"`
		ChildProc  string `json:"child_process" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	detections := h.engine.ProcessEvent(req.AgentID, req.ParentProc, req.ChildProc, 0, 0, "")
	c.JSON(http.StatusOK, gin.H{
		"suspicious": len(detections) > 0,
		"detections": detections,
	})
}

// AnomalyScore handles POST /api/v1/admin/ml/anomaly-score
func (h *MLHandler) AnomalyScore(c *gin.Context) {
	var req struct {
		Features []float64 `json:"features" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	score := h.engine.Forest.Score(req.Features)
	c.JSON(http.StatusOK, gin.H{
		"score":      score,
		"is_anomaly": score > 0.6,
	})
}
