package handlers

import (
	"log/slog"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"
)

// AlertActionHandler handles per-alert action endpoints.
type AlertActionHandler struct {
	pool *pgxpool.Pool
}

// NewAlertActionHandler creates a new AlertActionHandler.
func NewAlertActionHandler(pool *pgxpool.Pool) *AlertActionHandler {
	return &AlertActionHandler{pool: pool}
}

// validAlertStatuses は利用者が付けられる状態。alerts_status_check（open /
// investigating / resolved / false_positive / auto_resolved）に合わせる。
// 以前は 'suppressed' を通していたが表の CHECK が拒むので、付けようとすると
// 毎回 23514 → 500 だった。逆に表が許す 'false_positive' は断っていた。
// 'auto_resolved' は自動で閉じる経路（stale_alert_closer など）だけが付ける。
var validAlertStatuses = map[string]bool{
	"open": true, "investigating": true, "resolved": true, "false_positive": true,
}

// isValidAlertStatus reports whether s is an accepted alert status value.
func isValidAlertStatus(s string) bool { return validAlertStatuses[s] }

// UpdateStatus handles POST /api/v1/alerts/:id/status
func (h *AlertActionHandler) UpdateStatus(c *gin.Context) {
	id := c.Param("id")
	tenantID, ok := TenantOrAbort(c)
	if !ok {
		return
	}
	var req struct {
		Status string `json:"status" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if !isValidAlertStatus(req.Status) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "無効なステータスです"})
		return
	}
	if !isValidUUID(id) {
		c.JSON(http.StatusNotFound, gin.H{"error": "アラートが見つかりません"})
		return
	}
	// 状態の変更は記録と一緒に書く（setAlertStatus）。他テナントの ID は 404。
	n, err := setAlertStatus(c.Request.Context(), h.pool, tenantID, []string{id}, req.Status, statusChangedBy(c))
	if err != nil {
		slog.Error("アラートの状態変更に失敗しました", "id", id, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "アラートの状態を変えられませんでした"})
		return
	}
	if n == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "アラートが見つかりません"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"id": id, "status": req.Status})
}

// Enrich handles POST /api/v1/alerts/:id/enrich
// Triggers async VT enrichment for the alert.
func (h *AlertActionHandler) Enrich(c *gin.Context) {
	id := c.Param("id")
	// Verify alert exists
	var title string
	err := h.pool.QueryRow(c.Request.Context(),
		`SELECT title FROM alerts WHERE id=$1`, id).Scan(&title)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "アラートが見つかりません"})
		return
	}
	// Trigger enrichment asynchronously (update enrichment JSONB with pending status)
	_, err = h.pool.Exec(c.Request.Context(),
		`UPDATE alerts SET enrichment = jsonb_set(COALESCE(enrichment, '{}'), '{status}', '"pending"'), updated_at=NOW() WHERE id=$1`,
		id)
	// **依頼を書けなければ「受け付けました」と答えない。** 後段
	// （alert_enrichment_pipeline.go）はこの pending の印を拾って動くので、
	// 書けなかった依頼は誰にも拾われない。以前はログだけで 202 を返していた。
	if err != nil {
		slog.Warn("VTエンリッチメント開始失敗", "error", err, "id", id)
	}
	if !WriteOK(c, err) {
		return
	}
	c.JSON(http.StatusAccepted, gin.H{
		"message": "VT解析リクエストを受け付けました",
		"id":      id,
		"status":  "pending",
		"note":    "VIRUSTOTAL_API_KEYが設定されている場合、バックグラウンドで処理されます",
	})
}
