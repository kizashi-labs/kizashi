package handlers

import (
	"context"
	"errors"
	"fmt"
	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/safego"
	"github.com/jackc/pgx/v5/pgxpool"
	"log/slog"
	"net/http"
	"regexp"
	"time"
	"unicode"

	"github.com/edr-platform/server/internal/email"
	"github.com/edr-platform/server/internal/store"
	"github.com/gin-gonic/gin"
)

// PasswordResetHandler はパスワードリセット機能を管理するハンドラー。
type PasswordResetHandler struct {
	resetStore *store.PasswordResetStore
	userStore  *store.UserStore
	baseURL    string
	Mailer     *email.Sender
}

// NewPasswordResetHandler は PasswordResetHandler を作成する。
func NewPasswordResetHandler(resetStore *store.PasswordResetStore, userStore *store.UserStore, baseURL string, mailer *email.Sender) *PasswordResetHandler {
	return &PasswordResetHandler{
		resetStore: resetStore,
		userStore:  userStore,
		baseURL:    baseURL,
		Mailer:     mailer,
	}
}

// validateNewPassword はパスワードの最小要件を検証する。
// 最低8文字、英字と数字を含む必要がある。
func validateNewPassword(pw string) error {
	if len(pw) < 8 {
		return fmt.Errorf("パスワードは8文字以上必要です")
	}
	hasLetter := false
	hasDigit := false
	for _, r := range pw {
		if unicode.IsLetter(r) {
			hasLetter = true
		}
		if unicode.IsDigit(r) {
			hasDigit = true
		}
	}
	if !hasLetter || !hasDigit {
		return fmt.Errorf("パスワードには英字と数字の両方を含める必要があります")
	}
	return nil
}

var emailRegex = regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`)

// RequestReset はパスワードリセットリンクをメールで送信する。
// POST /api/v1/auth/password-reset/request
// Body: {"email": "user@example.com"}
// メールの存在有無に関わらず常に200を返す (メール存在漏洩を防ぐ)。
func (h *PasswordResetHandler) RequestReset(c *gin.Context) {
	var req struct {
		Email string `json:"email" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "メールアドレスが必要です"})
		return
	}

	if !emailRegex.MatchString(req.Email) {
		// 不正な形式でも200を返す
		c.JSON(http.StatusOK, gin.H{"message": "メールを送信しました"})
		return
	}

	// ユーザー検索 — 見つからなくても200を返す
	userObj, err := h.userStore.GetByEmail(c.Request.Context(), req.Email)
	if err == nil && userObj != nil {
		userID := userObj.ID
		fullName := userObj.FullName
		rawToken, err := h.resetStore.Create(c.Request.Context(), userID)
		if err == nil {
			resetLink := fmt.Sprintf("%s/auth/reset-password?token=%s", h.baseURL, rawToken)
			safego.Go("handlers.PasswordResetHandler.RequestReset", func() {
				mailCtx, mailCancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer mailCancel()
				if err := h.Mailer.SendPasswordReset(mailCtx, req.Email, fullName, resetLink); err != nil {
					slog.Warn("パスワードリセットメールの送信に失敗しました", "email", req.Email, "error", err)
				}
			})
		} else {
			slog.Warn("パスワードリセットトークン生成エラー", "error", err)
		}
	}

	c.JSON(http.StatusOK, gin.H{"message": "メールを送信しました"})
}

// ConfirmReset はトークンを検証し、パスワードを更新する。
// POST /api/v1/auth/password-reset/confirm
// Body: {"token": "<raw>", "new_password": "..."}
func (h *PasswordResetHandler) ConfirmReset(c *gin.Context) {
	var req struct {
		Token       string `json:"token" binding:"required"`
		NewPassword string `json:"new_password" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "token と new_password が必要です"})
		return
	}

	if err := validateNewPassword(req.NewPassword); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	// トークンを使う前に確かめる（使ってから断ると、再設定のメールを取り直すことになる）。
	var pool *pgxpool.Pool
	if h.userStore != nil {
		pool = h.userStore.Pool()
	}
	if rejectByPasswordPolicy(c, pool, req.NewPassword) {
		return
	}

	userID, err := h.resetStore.Verify(c.Request.Context(), req.Token)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "無効または期限切れのトークンです"})
		return
	}

	// Verify はトークンを使い切らない（使い切るのはこの後、パスワードを変える直前）ので、ここで断っても取り直しは要りません。
	// Verify はトークンを使い切らない（MarkUsed は後）ので、断っても取り直しは要りません。
	if rejectByPasswordPolicyForUser(c, pool, userID, req.NewPassword) {
		return
	}
	// **パスワードを変える前にトークンを使い切る。** 以前は変えた後に使い切り、
	// 失敗してもログだけで「変更しました」と答えていた。その場合トークンは
	// 有効なまま残り、同じリンクで期限（1 時間）まで何度でもパスワードを
	// 変えられた。使い切れなければ、パスワードは変えずに断る。
	if err := h.resetStore.MarkUsed(c.Request.Context(), req.Token); err != nil {
		if errors.Is(err, store.ErrInvalidResetToken) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "無効または期限切れのトークンです"})
			return
		}
		slog.Error("パスワード再設定: トークンを使用済みにできませんでした", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "パスワードを変更できませんでした（変更はしていません）"})
		return
	}
	if err := h.userStore.UpdatePassword(c.Request.Context(), userID, req.NewPassword); err != nil {
		// トークンは使い切った後なので、利用者は再設定のメールを取り直す。
		// 逆の順（変えてから使い切る）だと、使い切れなかったときにトークンが残る。
		c.JSON(http.StatusInternalServerError, gin.H{"error": "パスワードの更新に失敗しました。お手数ですが、再設定のメールを取り直してください"})
		return
	}
	// 変更を求められていた（期限切れ・管理者の要求）利用者が、メールで再設定した
	// 場合も要求を解きます。解かないと、変えたばかりなのに次のログインでまた
	// 変更を求められ、しかも今設定したものは履歴で断られます。
	if err := h.userStore.ClearMustChangePassword(c.Request.Context(), userID); err != nil {
		metrics.BackgroundFailed("password_change", err,
			"パスワード再設定後に変更の要求を消せませんでした。次のログインでまた変更を求められます",
			"user_id", userID)
	}

	c.JSON(http.StatusOK, gin.H{"message": "パスワードを変更しました"})
}
