package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/auth"
)

// SessionHandler provides session management endpoints.
type SessionHandler struct {
	pool *pgxpool.Pool

	// blocklist は認証ミドルウェアが見ている失効の一覧。
	//
	// ★**以前はこのハンドラから届いていませんでした。** 下の 4 本の失効は
	// `user_sessions` を UPDATE するだけで、ミドルウェアはメモリの blocklist
	// しか見ないので、**次に再起動するまで 1 つも効かなかった**（「全端末から
	// ログアウト」も、管理者の強制ログアウトも）。失効させたトークンを
	// RETURNING で受け取り、このプロセスではすぐ効かせる。他の replica には
	// `TokenBlocklist.StartResync` が届ける。
	blocklist *auth.TokenBlocklist

	// PlatformTenantID is the tenant whose admins operate the platform. They
	// see and revoke every tenant's sessions; other admins only their own
	// tenant's. user_sessions has no tenant column — the user does.
	PlatformTenantID string
}

// adminScope returns the tenant an admin's session operations are limited to,
// "" for the platform operator (no limit). ok is false when the caller names
// no tenant, which must not widen to every tenant.
func (h *SessionHandler) adminScope(c *gin.Context) (tenant string, ok bool) {
	tid := c.GetString("tenant_id")
	if h.PlatformTenantID != "" && strings.EqualFold(tid, h.PlatformTenantID) {
		return "", true
	}
	if tid == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "テナントを特定できないため、この操作はできません", "tenant_missing": true})
		return "", false
	}
	return tid, true
}

// NewSessionHandler creates a new SessionHandler.
//
// blocklist が nil だと、失効は表に書かれるだけで、このプロセスでは
// 次の読み直し（StartResync）まで効かない。
func NewSessionHandler(pool *pgxpool.Pool, blocklist *auth.TokenBlocklist) *SessionHandler {
	return &SessionHandler{pool: pool, blocklist: blocklist}
}

// revokeRows は `UPDATE ... RETURNING jti, expires_at` の結果を blocklist に入れ、
// 失効させた件数を返す。
//
// **件数は RETURNING から数える。** RowsAffected と別に数えると、2 つの数が
// 食い違ったときにどちらを信じるかという問いが生まれる。
func (h *SessionHandler) revokeRows(ctx context.Context, rows pgx.Rows) (int, error) {
	defer rows.Close()
	n := 0
	for rows.Next() {
		var jti string
		var exp time.Time
		if err := rows.Scan(&jti, &exp); err != nil {
			return n, err
		}
		n++
		if h.blocklist != nil {
			h.blocklist.MarkRevoked(jti, exp)
		}
	}
	if err := rows.Err(); err != nil {
		return n, err
	}
	if n > 0 && h.blocklist == nil {
		slog.Warn("失効を表に書きましたが、このプロセスの失効一覧が結線されていません。"+
			"次の読み直しまで効きません", "revoked", n)
	}
	return n, nil
}

// hashToken returns the SHA-256 hex digest of the given token string.
func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// sessionRow is the DB row shape for user sessions.
type sessionRow struct {
	ID           string    `json:"id"`
	UserID       string    `json:"user_id"`
	IPAddress    string    `json:"ip_address"`
	UserAgent    string    `json:"user_agent"`
	CreatedAt    time.Time `json:"created_at"`
	LastActiveAt time.Time `json:"last_active_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	Revoked      bool      `json:"revoked"`
}

// sessionWithUser extends sessionRow with user info for admin views.
type sessionWithUser struct {
	sessionRow
	Username string `json:"user_name"`
	Email    string `json:"user_email"`
}

// ListSessions returns the authenticated user's active (non-revoked, non-expired) sessions.
//
// GET /api/v1/auth/sessions
func (h *SessionHandler) ListSessions(c *gin.Context) {
	userID, _ := c.Get("user_id")
	userIDStr, _ := userID.(string)

	rows, err := h.pool.Query(c.Request.Context(), `
		SELECT id, user_id, COALESCE(ip_address::text,''), COALESCE(user_agent,''),
		       created_at, last_active_at, expires_at, revoked
		FROM user_sessions
		WHERE user_id = $1
		  AND revoked = false
		  AND expires_at > NOW()
		ORDER BY last_active_at DESC`,
		userIDStr,
	)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "セッション一覧の取得に失敗しました"})
		return
	}
	defer rows.Close()

	sessions := make([]sessionRow, 0)
	for rows.Next() {
		var s sessionRow
		if err := rows.Scan(&s.ID, &s.UserID, &s.IPAddress, &s.UserAgent,
			&s.CreatedAt, &s.LastActiveAt, &s.ExpiresAt, &s.Revoked); err != nil {
			continue
		}
		sessions = append(sessions, s)
	}
	if rows.Err() != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "セッションの読み取りに失敗しました"})
		return
	}

	c.JSON(http.StatusOK, sessions)
}

// ListAllSessions returns all active sessions across all users (admin only).
//
// GET /api/v1/admin/sessions
func (h *SessionHandler) ListAllSessions(c *gin.Context) {
	scope, ok := h.adminScope(c)
	if !ok {
		return
	}
	rows, err := h.pool.Query(c.Request.Context(), `
		SELECT s.id, s.user_id, COALESCE(s.ip_address::text,''),
		       COALESCE(NULLIF(s.user_agent,''), s.device_info->>'user_agent', ''),
		       s.created_at, s.last_active_at, s.expires_at, s.revoked,
		       COALESCE(u.full_name,''), COALESCE(u.email,'')
		FROM user_sessions s
		LEFT JOIN users u ON u.id = s.user_id
		WHERE ($1::text = '' OR u.tenant_id = NULLIF($1, '')::uuid)
		ORDER BY s.last_active_at DESC
		LIMIT 500`, scope,
	)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "セッション一覧の取得に失敗しました"})
		return
	}
	defer rows.Close()

	sessions := make([]sessionWithUser, 0)
	for rows.Next() {
		var s sessionWithUser
		if err := rows.Scan(
			&s.ID, &s.UserID, &s.IPAddress, &s.UserAgent,
			&s.CreatedAt, &s.LastActiveAt, &s.ExpiresAt, &s.Revoked,
			&s.Username, &s.Email,
		); err != nil {
			continue
		}
		sessions = append(sessions, s)
	}
	if rows.Err() != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "セッションの読み取りに失敗しました"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"sessions": sessions})
}

// RevokeSession revokes a specific session by ID (user's own sessions only).
//
// DELETE /api/v1/auth/sessions/:id
func (h *SessionHandler) RevokeSession(c *gin.Context) {
	sessionID := c.Param("id")
	if sessionID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "セッションIDが必要です"})
		return
	}

	userID, _ := c.Get("user_id")
	userIDStr, _ := userID.(string)

	rows, err := h.pool.Query(c.Request.Context(), `
		UPDATE user_sessions
		SET revoked = true, revoked_at = NOW()
		WHERE id = $1 AND user_id = $2 AND revoked = false
		RETURNING jti, expires_at`,
		sessionID, userIDStr,
	)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "セッションの失効に失敗しました"})
		return
	}
	n, err := h.revokeRows(c.Request.Context(), rows)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "セッションの失効に失敗しました"})
		return
	}
	if n == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "セッションが見つからないか、アクセス権がありません"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "セッションを失効させました"})
}

// RevokeAllSessions revokes ALL sessions for the authenticated user (logout everywhere).
//
// DELETE /api/v1/auth/sessions
func (h *SessionHandler) RevokeAllSessions(c *gin.Context) {
	userID, _ := c.Get("user_id")
	userIDStr, _ := userID.(string)

	rows, err := h.pool.Query(c.Request.Context(), `
		UPDATE user_sessions
		SET revoked = true, revoked_at = NOW()
		WHERE user_id = $1 AND revoked = false
		RETURNING jti, expires_at`,
		userIDStr,
	)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "セッションの失効に失敗しました"})
		return
	}
	n, err := h.revokeRows(c.Request.Context(), rows)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "セッションの失効に失敗しました"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "すべてのセッションを失効させました",
		"revoked": n,
	})
}

// AdminRevokeSession allows an admin to revoke any session by ID.
//
// DELETE /api/v1/admin/sessions/:id
func (h *SessionHandler) AdminRevokeSession(c *gin.Context) {
	sessionID := c.Param("id")
	if sessionID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "セッションIDが必要です"})
		return
	}
	scope, ok := h.adminScope(c)
	if !ok {
		return
	}

	rows, err := h.pool.Query(c.Request.Context(), `
		UPDATE user_sessions
		SET revoked = true, revoked_at = NOW()
		WHERE id = $1 AND revoked = false
		  AND ($2::text = '' OR user_id IN (SELECT id FROM users WHERE tenant_id = NULLIF($2, '')::uuid))
		RETURNING jti, expires_at`,
		sessionID, scope,
	)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "セッションの失効に失敗しました"})
		return
	}
	n, err := h.revokeRows(c.Request.Context(), rows)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "セッションの失効に失敗しました"})
		return
	}
	if n == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "セッションが見つかりません"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "セッションを失効させました"})
}

// AdminRevokeUserSessions revokes all sessions for a specific user (admin only).
//
// DELETE /api/v1/admin/users/:user_id/sessions
func (h *SessionHandler) AdminRevokeUserSessions(c *gin.Context) {
	targetUserID := c.Param("id")
	if targetUserID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "ユーザーIDが必要です"})
		return
	}
	scope, ok := h.adminScope(c)
	if !ok {
		return
	}

	rows, err := h.pool.Query(c.Request.Context(), `
		UPDATE user_sessions
		SET revoked = true, revoked_at = NOW()
		WHERE user_id = $1 AND revoked = false
		  AND ($2::text = '' OR user_id IN (SELECT id FROM users WHERE tenant_id = NULLIF($2, '')::uuid))
		RETURNING jti, expires_at`,
		targetUserID, scope,
	)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "セッションの失効に失敗しました"})
		return
	}
	n, err := h.revokeRows(c.Request.Context(), rows)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "セッションの失効に失敗しました"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"message": "ユーザーのすべてのセッションを失効させました",
		"revoked": n,
	})
}
