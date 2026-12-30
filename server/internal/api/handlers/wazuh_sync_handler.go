package handlers

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/edr-platform/server/internal/store"
	edrsync "github.com/edr-platform/server/internal/sync"
	"github.com/gin-gonic/gin"
)

// WazuhSyncHandler は画面の「今すぐ同期」と「接続テスト」を受けます。
//
// 同期処理そのものは以前から internal/sync にありましたが、**定期実行の
// goroutine から呼ばれるだけで、画面から叩く入口がありませんでした。**
// 画面は `POST /api/v1/ingest/wazuh/sync` を呼んでいて、それは登録されて
// いないルートなので必ず 404 でした。
type WazuhSyncHandler struct {
	// syncer は WAZUH_MANAGER_URL / WAZUH_PASSWORD が設定されているときだけ
	// 作られます。nil は「連携が設定されていない」という意味で、
	// **失敗ではありません**。区別して伝えます。
	syncer *edrsync.WazuhSyncer
}

// NewWazuhSyncHandler creates a new WazuhSyncHandler. syncer may be nil.
func NewWazuhSyncHandler(syncer *edrsync.WazuhSyncer) *WazuhSyncHandler {
	return &WazuhSyncHandler{syncer: syncer}
}

// Configured は Wazuh 連携が設定されているかを返します。
func (h *WazuhSyncHandler) Configured() bool { return h != nil && h.syncer != nil }

// SyncNow POST /api/v1/ingest/wazuh/sync
//
// 実際に同期できた件数を返します。**固定値を返して成功に見せることはしません。**
func (h *WazuhSyncHandler) SyncNow(c *gin.Context) {
	if !h.Configured() {
		// 「設定されていない」と「同期に失敗した」は別の話です。運用担当が
		// 見るべき場所が違います。
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error":      "Wazuh 連携が設定されていません",
			"detail":     "WAZUH_MANAGER_URL と WAZUH_PASSWORD を設定して api を再起動してください",
			"configured": false,
		})
		return
	}

	// 同期は全テナントの agents / vulnerabilities を書く（定期実行と同じ）。
	// このルートは管理者の JWT の下にあるので、要求の文脈には管理者の
	// テナントが入っている。それをそのまま渡すと、RLS が書き込みを管理者の
	// テナントに絞る —— 定期実行とは結果が変わる。だから**管理者であることを
	// 確かめた後で**、テナントを持たない全テナントの文脈に切り替える。
	// 要求が切れたら同期も止める（これまでどおり）。
	sctx, cancel := context.WithCancel(store.WithSystemAccess(context.Background()))
	defer cancel()
	stop := context.AfterFunc(c.Request.Context(), cancel)
	defer stop()
	agents, vulns, err := h.syncer.SyncNow(sctx)
	if errors.Is(err, edrsync.ErrSyncAlreadyRunning) {
		c.JSON(http.StatusConflict, gin.H{"error": "同期が既に実行中です"})
		return
	}
	if err != nil {
		// 片方だけ成功していることがあるので、件数も一緒に返します。
		// **「失敗したが 12 件は入った」を「成功」とも「全滅」とも読ませない**
		// ためです。
		slog.Error("Wazuh 手動同期に失敗しました", "error", err, "agents", agents, "vulnerabilities", vulns)
		c.JSON(http.StatusBadGateway, gin.H{
			"error":           err.Error(),
			"agents":          agents,
			"vulnerabilities": vulns,
		})
		return
	}

	slog.Info("Wazuh 手動同期完了", "agents", agents, "vulnerabilities", vulns)
	c.JSON(http.StatusOK, gin.H{
		"agents":          agents,
		"vulnerabilities": vulns,
	})
}

// Ping は Wazuh Manager への到達性を確かめます。WazuhStatus から呼ばれます。
//
// 返り値は (到達できたか, 理由)。未設定のときは第 3 返り値が false になり、
// 「到達できなかった」ではなく「確かめていない」を意味します。
func (h *WazuhSyncHandler) Ping(c *gin.Context) (bool, string, bool) {
	if !h.Configured() {
		return false, "", false
	}
	if err := h.syncer.Ping(c.Request.Context()); err != nil {
		return false, err.Error(), true
	}
	return true, "", true
}
