package handlers

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/edr-platform/server/internal/store"
	"github.com/gin-gonic/gin"
)

// EnrollmentTokenStore is what the enrollment token endpoints need from
// store.AgentStore (an interface so the handler tests need no database).
type EnrollmentTokenStore interface {
	IssueEnrollmentToken(ctx context.Context, actor store.AuditActor, label string, ttl time.Duration, maxUses int) (string, *store.EnrollmentToken, error)
	ListEnrollmentTokens(ctx context.Context, includeInactive bool) ([]store.EnrollmentToken, error)
	RevokeEnrollmentToken(ctx context.Context, actor store.AuditActor, id string) (bool, error)
	EnrollmentTokenAgents(ctx context.Context, id string) (bool, []store.EnrollmentTokenAgent, error)
	LegacyEnrollmentTokenState(ctx context.Context) (store.LegacyEnrollmentToken, error)
	SetLegacyEnrollmentDeadline(ctx context.Context, actor store.AuditActor, until *time.Time) error
	RotateLegacyEnrollmentToken(ctx context.Context, actor store.AuditActor, newToken string) error
}

// managedSettingKeys are settings the generic PUT /settings must not write.
// They change only through their own endpoints, which record who did it.
//
// 設定画面は読み込んだ設定をまるごと PUT し直す。enrollment_token をここで
// 書けると、別の画面（や別の運用者）が作り直したトークンを、古い画面の保存が
// 黙って元に戻す。期限も同じで、止めたはずの共通トークンが生き返る。
var managedSettingKeys = map[string]bool{
	"enrollment_token":              true,
	"enrollment_token_legacy_until": true,
}

func auditActor(c *gin.Context) store.AuditActor {
	uid, _ := c.Get("user_id")
	s, _ := uid.(string)
	return store.AuditActor{UserID: s, IP: c.ClientIP()}
}

func (h *SettingsHandler) enrollmentStoreOrAbort(c *gin.Context) (EnrollmentTokenStore, bool) {
	if h.Enrollment == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "登録トークンの管理は利用できません"})
		return nil, false
	}
	return h.Enrollment, true
}

type issueEnrollmentTokenRequest struct {
	Label    string `json:"label"`
	TTLHours int    `json:"ttl_hours"`
	MaxUses  int    `json:"max_uses"`
}

// IssueEnrollmentToken issues a per-issue enrollment token.
// POST /api/v1/settings/enrollment-tokens
//
// The plaintext is in this response and nowhere else: only its hash is stored.
func (h *SettingsHandler) IssueEnrollmentToken(c *gin.Context) {
	es, ok := h.enrollmentStoreOrAbort(c)
	if !ok {
		return
	}
	var req issueEnrollmentTokenRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "無効なリクエストです"})
		return
	}
	if req.TTLHours < 0 || req.MaxUses < 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "有効期間と使用回数は正の数で指定してください"})
		return
	}
	// 掛け算の前に上限を見る。time.Duration は int64 なので、大きな値は
	// 掛けた時点で一周して短い正の値になり、範囲の検査を通ってしまう。
	if req.TTLHours > int(store.MaxEnrollmentTokenTTL/time.Hour) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "有効期間が長すぎます（30 日まで）"})
		return
	}
	plain, tok, err := es.IssueEnrollmentToken(c.Request.Context(), auditActor(c), req.Label,
		time.Duration(req.TTLHours)*time.Hour, req.MaxUses)
	if errors.Is(err, store.ErrEnrollmentTokenParams) {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err != nil {
		slog.Error("登録トークンを発行できませんでした", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "登録トークンを発行できませんでした"})
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusCreated, gin.H{"token": plain, "enrollment_token": tok})
}

// ListEnrollmentTokens lists issued tokens (never their values).
// GET /api/v1/settings/enrollment-tokens?all=true
func (h *SettingsHandler) ListEnrollmentTokens(c *gin.Context) {
	es, ok := h.enrollmentStoreOrAbort(c)
	if !ok {
		return
	}
	toks, err := es.ListEnrollmentTokens(c.Request.Context(), c.Query("all") == "true")
	if err != nil {
		slog.Error("登録トークンの一覧を読めませんでした", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "登録トークンの一覧を取得できませんでした"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": toks})
}

// RevokeEnrollmentToken revokes one token.
// POST /api/v1/settings/enrollment-tokens/:id/revoke
func (h *SettingsHandler) RevokeEnrollmentToken(c *gin.Context) {
	es, ok := h.enrollmentStoreOrAbort(c)
	if !ok {
		return
	}
	found, err := es.RevokeEnrollmentToken(c.Request.Context(), auditActor(c), c.Param("id"))
	if err != nil {
		slog.Error("登録トークンを失効できませんでした", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "登録トークンを失効できませんでした"})
		return
	}
	if !found {
		c.JSON(http.StatusNotFound, gin.H{"error": "登録トークンが見つかりません"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "登録トークンを失効しました"})
}

// EnrollmentTokenAgents lists the endpoints that enrolled with one token.
// GET /api/v1/settings/enrollment-tokens/:id/agents
//
// 展開ウィザードの「接続を確認」が使う。端末一覧（/agents）を見ると、既に
// 居る端末を今回入れた端末として成功に見せる（見直し B4）。
func (h *SettingsHandler) EnrollmentTokenAgents(c *gin.Context) {
	es, ok := h.enrollmentStoreOrAbort(c)
	if !ok {
		return
	}
	found, agents, err := es.EnrollmentTokenAgents(c.Request.Context(), c.Param("id"))
	if err != nil {
		slog.Error("登録トークンで入った端末を読めませんでした", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "登録トークンで入った端末を取得できませんでした"})
		return
	}
	if !found {
		c.JSON(http.StatusNotFound, gin.H{"error": "登録トークンが見つかりません"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": agents})
}

// GetLegacyEnrollmentToken reports the shared legacy token's state.
// GET /api/v1/settings/enrollment-token/legacy
func (h *SettingsHandler) GetLegacyEnrollmentToken(c *gin.Context) {
	es, ok := h.enrollmentStoreOrAbort(c)
	if !ok {
		return
	}
	st, err := es.LegacyEnrollmentTokenState(c.Request.Context())
	if err != nil {
		slog.Error("共通の登録トークンの状態を読めませんでした", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "共通の登録トークンの状態を取得できませんでした"})
		return
	}
	c.JSON(http.StatusOK, st)
}

type legacyDeadlineRequest struct {
	// Until is RFC 3339: the legacy token stops being accepted at that time.
	Until *string `json:"until"`
	// DisableNow stops the legacy token immediately.
	DisableNow bool `json:"disable_now"`
	// Clear removes the deadline (the legacy token is accepted again).
	//
	// **外すのは明示したときだけ。** 以前は until が無い・空の本文でも期限を
	// 外していたので、古い画面や項目名の綴り違い（{"untill": …}）が、止めた
	// はずの期限も回数も無い共通トークンを黙って生き返らせた。
	Clear bool `json:"clear"`
}

// SetLegacyEnrollmentDeadline sets when the shared legacy token stops working.
// PUT /api/v1/settings/enrollment-token/legacy
func (h *SettingsHandler) SetLegacyEnrollmentDeadline(c *gin.Context) {
	es, ok := h.enrollmentStoreOrAbort(c)
	if !ok {
		return
	}
	var req legacyDeadlineRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "無効なリクエストです"})
		return
	}
	set := 0
	for _, b := range []bool{req.DisableNow, req.Clear, req.Until != nil && strings.TrimSpace(*req.Until) != ""} {
		if b {
			set++
		}
	}
	if set != 1 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "until・disable_now・clear のどれか 1 つを指定してください"})
		return
	}
	var until *time.Time
	switch {
	case req.DisableNow:
		now := time.Now().UTC()
		until = &now
	case req.Until != nil && strings.TrimSpace(*req.Until) != "":
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(*req.Until))
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "until は RFC 3339 の日時で指定してください"})
			return
		}
		until = &t
	}
	if err := es.SetLegacyEnrollmentDeadline(c.Request.Context(), auditActor(c), until); err != nil {
		slog.Error("共通の登録トークンの期限を保存できませんでした", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "期限を保存できませんでした"})
		return
	}
	h.GetLegacyEnrollmentToken(c)
}
