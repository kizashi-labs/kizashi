package handlers

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/edr-platform/server/internal/auth"
	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/store"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// UsersHandler provides user management endpoints (admin only).
type UsersHandler struct {
	Store       *store.UserStore
	UserCache   *auth.UserStatusCache      // optional; invalidated on deactivation
	PolicyStore *store.PasswordPolicyStore // optional; enforces password policy on changes

	// Audit receives semantic audit rows (action='role_change'). optional.
	//
	// HTTP の監査 middleware は "PUT /api/v1/users/:id" しか書けず、それが
	// ロール変更なのか有効/無効の切り替えなのかは本文を読まないと分からない。
	// insider_threat_detector は action='role_change' の行を数えて権限昇格を
	// 検知するので、**意味のわかる行はここで書く**。この語彙の読み手と書き手の
	// 対応は scheduler 側の契約テストが握っている。
	Audit *store.AuditStore

	// PlatformTenantID は運用者のテナント。Me が is_platform_operator を
	// 答えるのに使う（画面が運用者だけの入力欄を出し分けるため）。
	PlatformTenantID string

	// IssueToken は新しいログインのトークンを出す（AuthHandler.IssueToken）。
	// 自分のパスワードを変えた人に、変えた後のトークンを返すのに使う。optional。
	IssueToken func(userID, role, tenantID string) (string, error)
}

func NewUsersHandler(s *store.UserStore) *UsersHandler {
	return &UsersHandler{Store: s}
}

var validUserRoles = map[string]bool{"admin": true, "analyst": true, "viewer": true}

// isValidUserRole reports whether r is an accepted user role.
func isValidUserRole(r string) bool { return validUserRoles[r] }

// ListUsers returns all users.
// GET /api/v1/users
func (h *UsersHandler) List(c *gin.Context) {
	users, err := h.Store.List(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "ユーザー一覧の取得に失敗しました"})
		return
	}
	if users == nil {
		users = []*store.UserRow{}
	}
	c.JSON(http.StatusOK, gin.H{"data": users, "total": len(users)})
}

// Get returns one user (admin only).
// GET /api/v1/users/:id
//
// 利用者ごとの操作履歴の画面（/admin/users/[id]/activity）が名前と役割を出すのに使う。
// **別のテナントの利用者は 404 にする**（在ることも言わない）。`GetByID` はテナントで
// 絞らないので、ここで呼び手のテナントと突き合わせる。運用者だけは全テナントを見る。
func (h *UsersHandler) Get(c *gin.Context) {
	id := c.Param("id")
	if _, err := uuid.Parse(id); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "ユーザー ID の形式が正しくありません"})
		return
	}
	u, err := h.Store.GetByID(c.Request.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": "ユーザーが見つかりません"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "ユーザーの取得に失敗しました"})
		return
	}
	if !userVisibleTo(u.TenantID, c.GetString("tenant_id"), h.isPlatformOperator(c)) {
		c.JSON(http.StatusNotFound, gin.H{"error": "ユーザーが見つかりません"})
		return
	}
	c.JSON(http.StatusOK, u)
}

// userVisibleTo は、テナント userTenant の利用者を、テナント callerTenant の管理者に
// 見せてよいかを返す。運用者は全部見る。呼び手のテナントが分からないときは見せない。
func userVisibleTo(userTenant, callerTenant string, operator bool) bool {
	if operator {
		return true
	}
	callerTenant = strings.TrimSpace(callerTenant)
	if callerTenant == "" {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(userTenant), callerTenant)
}

// CreateUser creates a new user (admin only).
// POST /api/v1/users
func (h *UsersHandler) Create(c *gin.Context) {
	var req struct {
		Email    string `json:"email" binding:"required"`
		Password string `json:"password" binding:"required"`
		FullName string `json:"full_name"`
		Role     string `json:"role"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "メールアドレスとパスワードが必要です"})
		return
	}

	if req.Role == "" {
		req.Role = "analyst"
	}
	if !isValidUserRole(req.Role) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "無効なロールです (admin/analyst/viewer)"})
		return
	}

	if rejectByPasswordPolicy(c, h.policyPool(), req.Password) {
		return
	}

	user, err := h.Store.Create(c.Request.Context(), req.Email, req.Password, req.FullName, req.Role)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": dbErrMsg(err)})
		return
	}
	c.JSON(http.StatusCreated, user)
}

// policyPool はポリシーを読む pool です（UserStore と同じ DB）。
func (h *UsersHandler) policyPool() *pgxpool.Pool {
	if h.Store == nil {
		return nil
	}
	return h.Store.Pool()
}

// UpdatePassword changes a user's password.
// PUT /api/v1/users/:id/password
func (h *UsersHandler) UpdatePassword(c *gin.Context) {
	id := c.Param("id")

	// Users can change their own password; admins can change anyone's
	callerID, _ := c.Get("user_id")
	callerRole, _ := c.Get("user_role")
	isSelf := callerID == id
	isAdmin := callerRole == "admin"

	if !isSelf && !isAdmin {
		c.JSON(http.StatusForbidden, gin.H{"error": "自分のパスワードのみ変更できます"})
		return
	}

	var req struct {
		CurrentPassword string `json:"current_password"`
		Password        string `json:"password" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "新しいパスワードが必要です"})
		return
	}
	// 以前はポリシーを読めないと「8 文字以上」だけで通していました。
	if rejectByPasswordPolicy(c, h.policyPool(), req.Password) {
		return
	}

	// Non-admin callers must provide their current password
	if isSelf && !isAdmin {
		if req.CurrentPassword == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "現在のパスワードを入力してください"})
			return
		}
		if err := h.Store.VerifyCurrentPassword(c.Request.Context(), id, req.CurrentPassword); err != nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
			return
		}
	}

	// ★履歴と比べるのは**今のパスワードを確かめた後**です。前に比べると、
	// 「直近に使ったパスワードです」の 400 が、今のパスワードを知らない人
	// （盗んだセッションだけを持つ人）への推測の答えになります。
	if rejectByPasswordPolicyForUser(c, h.policyPool(), id, req.Password) {
		return
	}
	if err := h.Store.UpdatePassword(c.Request.Context(), id, req.Password); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "パスワードの更新に失敗しました"})
		return
	}
	// 初回パスワード変更フラグをクリア。
	//
	// **落ちると、変えたのに「変えてください」と言われ続けます。**
	// パスワード自体は更新できているので 500 にはしません（もう一度
	// 変えさせる方が悪い形です）—— 跡は件数に残します。
	if err := h.Store.ClearMustChangePassword(c.Request.Context(), id); err != nil {
		metrics.BackgroundFailed("password_change", err,
			"初回パスワード変更フラグを消せませんでした。変更後も変更を求められ続けます",
			"user_id", id)
	}

	resp := gin.H{"message": "パスワードを更新しました"}
	afterPasswordChanged(c, resp, id, isSelf, h.UserCache, h.IssueToken)
	c.JSON(http.StatusOK, resp)
}

// afterPasswordChanged はパスワードを変えた後の後始末を resp に足す。
// PUT /users/:id/password と PUT /profile/password の両方が通る。
//
// **変える前に発行したトークンは、もう通らない**（台帳 P1-26。認証の
// ミドルウェアが password_changed_at と JWT の発行時刻を比べる。
// password_changed_at は migration 544 のトリガが書く）。このプロセスの
// キャッシュはすぐ捨てて、他のセッション（乗っ取られていたなら相手のもの）を
// TTL を待たずに切る。
//
// 自分で変えた人は、いま使っているトークンも「変更より前」になる。そのまま
// だと変えた直後に締め出されるので、新しいトークンを返す。画面はこれに
// 差し替える。出せなければ relogin_required を立てる（黙って締め出さない）。
//
// 以前は /profile/password がこのどちらもしていなかった。キャッシュの TTL の
// あいだ他のセッションが生き残り、TTL が過ぎると変えた本人が締め出された。
func afterPasswordChanged(c *gin.Context, resp gin.H, userID string, isSelf bool,
	cache *auth.UserStatusCache, issue func(userID, role, tenantID string) (string, error)) {
	if cache != nil {
		cache.Invalidate(userID)
	}
	if !isSelf {
		return
	}
	if issue == nil {
		resp["relogin_required"] = true
		return
	}
	role, _ := c.Get("user_role")
	tenantID, _ := c.Get("tenant_id")
	roleStr, _ := role.(string)
	tenantStr, _ := tenantID.(string)
	// 失敗は relogin_required で応答に載せる（呼び手の画面が再ログインへ送る）。
	if tok, err := issue(userID, roleStr, tenantStr); err == nil {
		resp["token"] = tok
	} else {
		slog.Warn("パスワード変更後のトークンを発行できませんでした（再ログインが要ります）", "user_id", userID, "error", err)
		resp["relogin_required"] = true
	}
}

// DeactivateUser deactivates a user account (admin only).
// DELETE /api/v1/users/:id
func (h *UsersHandler) Deactivate(c *gin.Context) {
	id := c.Param("id")
	if err := h.Store.SetActive(c.Request.Context(), id, false); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "ユーザーの無効化に失敗しました"})
		return
	}
	// Immediately evict from cache so next request gets rejected without waiting for TTL
	if h.UserCache != nil {
		h.UserCache.Invalidate(id)
	}
	c.JSON(http.StatusOK, gin.H{"message": "ユーザーを無効化しました", "id": id})
}

// Update updates a user's role and/or active status (admin only).
// PUT /api/v1/users/:id
func (h *UsersHandler) Update(c *gin.Context) {
	id := c.Param("id")

	var req struct {
		Role     *string `json:"role"`
		IsActive *bool   `json:"is_active"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "無効なリクエストです"})
		return
	}

	if req.Role != nil {
		validRoles := map[string]bool{"admin": true, "analyst": true, "viewer": true}
		if !validRoles[*req.Role] {
			c.JSON(http.StatusBadRequest, gin.H{"error": "無効なロールです (admin/analyst/viewer)"})
			return
		}
		// 旧ロールが読めないまま変更だけ進めない —— 監査行の old_role が欠けるし、
		// 存在しない id への UPDATE は 0 行で「成功」してしまう。
		before, err := h.Store.GetByID(c.Request.Context(), id)
		if err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": "ユーザーが見つかりません"})
			return
		}
		if err := h.Store.UpdateRole(c.Request.Context(), id, *req.Role); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "ロールの更新に失敗しました"})
			return
		}
		if before.Role != *req.Role {
			h.auditRoleChange(c, id, before.Role, *req.Role)
			// 認証は DB の役割を読む（台帳 P1-27）。この process のキャッシュを捨てて
			// 即時に効かせる（他の replica は TTL の 5 分以内）。
			if h.UserCache != nil {
				h.UserCache.Invalidate(id)
			}
		}
	}

	if req.IsActive != nil {
		if err := h.Store.SetActive(c.Request.Context(), id, *req.IsActive); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "ステータスの更新に失敗しました"})
			return
		}
		if h.UserCache != nil && !*req.IsActive {
			h.UserCache.Invalidate(id)
		}
	}

	user, err := h.Store.GetByID(c.Request.Context(), id)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"message": "更新しました", "id": id})
		return
	}
	c.JSON(http.StatusOK, user)
}

// UpdateMe updates the authenticated user's own profile (full_name only).
// PATCH /api/v1/users/me
func (h *UsersHandler) UpdateMe(c *gin.Context) {
	userID, _ := c.Get("user_id")
	userIDStr, _ := userID.(string)

	var req struct {
		FullName string `json:"full_name"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "無効なリクエストです"})
		return
	}

	if err := h.Store.UpdateFullName(c.Request.Context(), userIDStr, req.FullName); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "プロフィールの更新に失敗しました"})
		return
	}

	user, err := h.Store.GetByID(c.Request.Context(), userIDStr)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"message": "更新しました"})
		return
	}
	c.JSON(http.StatusOK, user)
}

// Me returns the current authenticated user's profile.
// GET /api/v1/users/me
func (h *UsersHandler) Me(c *gin.Context) {
	userID, _ := c.Get("user_id")
	userIDStr, _ := userID.(string)

	operator := h.isPlatformOperator(c)

	// Env admin has no DB record
	if userIDStr == "admin" {
		c.JSON(http.StatusOK, gin.H{
			"id":                   "admin",
			"email":                "admin@localhost",
			"role":                 "admin",
			"is_platform_operator": operator,
			"mfa_enabled":          false,
			"mfa_type":             "none",
			"totp_enabled":         false,
			"email_mfa_enabled":    false,
		})
		return
	}

	user, err := h.Store.GetByID(c.Request.Context(), userIDStr)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "ユーザーが見つかりません"})
		return
	}
	// MFA の種類。プロフィールの画面は TOTP とメール OTP のどちらが有効かを
	// これで出し分ける（以前は返しておらず、メール OTP の利用者も「TOTP が有効」と
	// 表示されていた）。
	mfaType, err := h.Store.GetMFAType(c.Request.Context(), userIDStr)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "MFA の設定を読めませんでした"})
		return
	}
	c.JSON(http.StatusOK, newMeResponse(user, operator, mfaType))
}

// meResponse は利用者の行に、画面が読む項目を足したもの（同じ階層に平らに出る）。
type meResponse struct {
	*store.UserRow
	IsPlatformOperator bool `json:"is_platform_operator"`
	// MFAType は none / totp / email。MFA が無効なら none。
	MFAType         string `json:"mfa_type"`
	TOTPEnabled     bool   `json:"totp_enabled"`
	EmailMFAEnabled bool   `json:"email_mfa_enabled"`
}

func newMeResponse(user *store.UserRow, operator bool, storedMFAType string) meResponse {
	r := meResponse{UserRow: user, IsPlatformOperator: operator}
	r.MFAType = activeMFAType(user.MFAEnabled, storedMFAType)
	r.TOTPEnabled = r.MFAType == "totp"
	r.EmailMFAEnabled = r.MFAType == "email"
	return r
}

// activeMFAType は有効な MFA の方式を返します（none / totp / email）。
//
// users.mfa_type は、TOTP の登録が書いていなかった時期の値が残っていることが
// あります（メール OTP を外した後の 'none' のまま TOTP を有効にした人など）。
// MFA が有効なのに 'email' 以外なら、方式は TOTP（列の既定でもある）と読みます。
func activeMFAType(enabled bool, stored string) string {
	if !enabled {
		return "none"
	}
	if stored == "email" {
		return "email"
	}
	return "totp"
}

// isPlatformOperator は呼び手がプラットフォーム運用者（運用者テナントの admin）
// かを返します。判定は platformOperatorMiddleware と同じく、トークンの role と
// tenant_id で行います。運用者だけが別テナントへ招待できるので、画面は招待先の
// テナント ID の欄をこれで出し分けます（ほかの管理者が入れても 403 になるだけ）。
func (h *UsersHandler) isPlatformOperator(c *gin.Context) bool {
	return isPlatformOperatorAdmin(c, h.PlatformTenantID)
}

// isPlatformOperatorAdmin は platformOperatorMiddleware と同じ判定（運用者の
// テナントの admin）。platformTenantID が空なら誰も運用者としない。
func isPlatformOperatorAdmin(c *gin.Context, platformTenantID string) bool {
	if platformTenantID == "" {
		return false
	}
	role, _ := c.Get("user_role")
	if role != "admin" {
		return false
	}
	tenantVal, _ := c.Get("tenant_id")
	tenantID, _ := tenantVal.(string)
	return strings.EqualFold(strings.TrimSpace(tenantID), platformTenantID)
}

// auditRoleChange records a semantic 'role_change' audit row.
// insider_threat_detector が読む語彙なので、名前を変えるときは読み手と一緒に。
func (h *UsersHandler) auditRoleChange(c *gin.Context, targetID, oldRole, newRole string) {
	recordRoleChange(c, h.Audit, targetID, oldRole, newRole)
}

// recordRoleChange は role_change の監査行を書く。役割を変える経路は 3 本あり
// （UsersHandler.Update、UserMgmt.Update、UserMgmt.ChangeRole）、以前は最初の
// 1 本しか書いていなかった。RBAC の画面が使う ChangeRole で権限を上げても、
// 内部不正の検知（role_change を数える）には映らなかった（台帳 P1-27）。
func recordRoleChange(c *gin.Context, audit *store.AuditStore, targetID, oldRole, newRole string) {
	if audit == nil {
		return
	}
	actorID, _ := c.Get("user_id")
	actorStr, _ := actorID.(string)
	if err := audit.Insert(c.Request.Context(), &store.AuditLog{
		UserID:     actorStr,
		Action:     "role_change",
		ResourceID: targetID,
		IPAddress:  c.ClientIP(),
		StatusCode: http.StatusOK,
		Details: map[string]interface{}{
			"target_user": targetID,
			"old_role":    oldRole,
			"new_role":    newRole,
		},
	}); err != nil {
		// ロール変更自体は成功している。監査だけが欠けたことを、件数に残す。
		metrics.BackgroundFailed("audit_role_change", err,
			"ロール変更の監査行を書けませんでした。権限昇格検知の材料が欠けます",
			"target", targetID)
	}
}

// ─── 管理者による MFA の解除 ──────────────────────────────────────────────
//
// **この 2 本はサーバに存在しませんでした。** 画面
// (`app/admin/mfa-management/page.tsx`) には「リセット」「解除」のボタンが
// あり、`POST /api/v1/users/:id/mfa/{reset,disable}` を呼びますが、
// 登録が無いので 404 になり、`onSuccess` は走らず一覧も変わりません。
// **MFA を紛失した利用者を、管理者が救済できない状態でした。**
//
// ★**綴りの似た `POST /api/v1/auth/mfa/disable` に繋いではいけません。**
// あちらは context の `user_id` を使う「自分の MFA を外す」実装です。
// 繋ぐと、管理者が「この利用者の MFA を解除しました」という画面を見ながら
// 自分の二要素を外します。走査の候補は、宛先が同じことを意味しません。
//
// reset と disable は、**この schema では同じ操作です。** `users` に
// 持っているのは `mfa_secret` と `mfa_enabled` だけで、「この利用者には
// MFA が必須」という per-user の方針は保存できません。**持っていない
// 区別を、あるかのように実装しません** —— 分かれるのは監査に残る action
// と、応答が名乗る内容だけです。

// clearUserMFA は 2 本の共通部分。action は監査に残る語彙。
func (h *UsersHandler) clearUserMFA(c *gin.Context, action, reason string) {
	targetID := c.Param("id")

	// **テナントを名乗れない接続には実行させません。** 分からないことを
	// 「どのテナントでもよい」と読み替えると、他テナントの利用者の二要素を
	// 外せます。
	tenantVal, _ := c.Get("tenant_id")
	tenantID, _ := tenantVal.(string)
	if tenantID == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "テナントを特定できないため実行できません。" +
				"APIキーではなくユーザートークンでお試しください",
			"tenant_missing": true,
		})
		return
	}

	ok, err := h.Store.ClearMFAEnrollment(c.Request.Context(), targetID, tenantID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "MFAの解除に失敗しました"})
		return
	}
	if !ok {
		// 他テナントの利用者と、存在しない利用者を区別しません。
		c.JSON(http.StatusNotFound, gin.H{"error": "ユーザーが見つかりません"})
		return
	}

	h.auditAdminUserAction(c, action, targetID, reason)

	c.JSON(http.StatusOK, gin.H{
		"message":     "MFAの登録を解除しました。次回ログイン時に再登録できます",
		"user_id":     targetID,
		"mfa_enabled": false,
		// **バックアップコードも消えたことを名乗ります。** 解除したのに
		// 古い紙のコードが通る、という状態を作らないための一部です。
		"backup_codes_cleared": true,
	})
}

// ResetMFA clears a user's MFA enrollment so they can enrol again.
// POST /api/v1/users/:id/mfa/reset  (admin only)
func (h *UsersHandler) ResetMFA(c *gin.Context) {
	h.clearUserMFA(c, "mfa_reset", "")
}

// DisableMFA turns a user's MFA off, recording the administrator's reason.
// POST /api/v1/users/:id/mfa/disable  (admin only)
func (h *UsersHandler) DisableMFA(c *gin.Context) {
	var req struct {
		Reason string `json:"reason"`
	}
	// 理由は任意。本文が無くても解除は通します（画面は理由なしでも押せます）。
	_ = c.ShouldBindJSON(&req)
	h.clearUserMFA(c, "mfa_disable", req.Reason)
}

// auditAdminUserAction は、管理者が他の利用者に対して行った操作を監査に残す
// （MFA の解除・ロック／解除・パスワード変更の強制）。reason は任意で、空なら残さない。
//
// **どれも権限昇格と同じ重さの操作です。** 二要素を外された利用者の
// 資格情報が漏れていれば、そのまま入れます。誰がいつ外したかが残らないと、
// 後から「その操作は正当だったか」を問えません。
//
// 以前は MFA の解除用（auditMFAClear）と、ロック・強制変更用の 2 本があり、
// 中身は reason の有無しか違わなかった（2026-12-16 に 1 本へ）。
func (h *UsersHandler) auditAdminUserAction(c *gin.Context, action, targetID, reason string) {
	if h.Audit == nil {
		return
	}
	details := map[string]interface{}{"target_user": targetID}
	if reason != "" {
		details["reason"] = reason
	}
	if err := h.Audit.Insert(c.Request.Context(), &store.AuditLog{
		UserID:     c.GetString("user_id"),
		Action:     action,
		ResourceID: targetID,
		IPAddress:  c.ClientIP(),
		StatusCode: http.StatusOK,
		Details:    details,
	}); err != nil {
		// 操作自体は成功している。監査だけが欠けたことを、件数に残す。
		metrics.BackgroundFailed("audit_"+action, err,
			"利用者への管理操作の監査行を書けませんでした。誰が行ったかが残りません",
			"target", targetID)
	}
}

// ─── 管理者によるロックとパスワード変更の強制 ─────────────────────────────
//
// **ユーザー管理の画面にはボタンがあり、経路がありませんでした（P3-1）。**
// PUT /admin/users/:id/lock と POST /admin/users/:id/force-reset は 404 で、
// 画面の「ロック中」の印も一覧が is_locked を返さないので常に出ませんでした。
//
// ロックは誤入力の自動ロック（locked_until）とは別の列（admin_locked_at）に
// 書き、認証のたびに見ます（auth.UserStatusCache.AcceptsToken）。ログイン中の
// セッションもその場で断ります。

// adminTargetTenant は、テナントを名乗れない接続を断り、対象 ID の形を確かめる。
// ok が false のときは応答を書き終えている。
func adminTargetTenant(c *gin.Context) (targetID, tenantID string, ok bool) {
	parsed, err := uuid.Parse(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "ユーザー ID の形式が正しくありません"})
		return "", "", false
	}
	// 正規の綴りに揃える。uuid.Parse はハイフン無しや {…}・urn:uuid: も受け、DB は
	// それを同じ利用者に解くが、文字列のままだと自分のロックの禁止（actor との比較）と
	// キャッシュの Invalidate（正規の綴りが鍵）をすり抜ける。
	targetID = parsed.String()
	tenantVal, _ := c.Get("tenant_id")
	tenantID, _ = tenantVal.(string)
	if strings.TrimSpace(tenantID) == "" {
		// 分からないことを「どのテナントでもよい」と読み替えると、
		// 他テナントの利用者をロックできます（clearUserMFA と同じ扱い）。
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "テナントを特定できないため実行できません。" +
				"APIキーではなくユーザートークンでお試しください",
			"tenant_missing": true,
		})
		return "", "", false
	}
	return targetID, tenantID, true
}

// SetLocked locks or unlocks a user account.
// PUT /api/v1/admin/users/:id/lock  {"locked": true|false}  (admin only)
func (h *UsersHandler) SetLocked(c *gin.Context) {
	targetID, tenantID, ok := adminTargetTenant(c)
	if !ok {
		return
	}
	var req struct {
		Locked *bool `json:"locked"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.Locked == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "locked (true/false) を指定してください"})
		return
	}
	actor := c.GetString("user_id")
	// 自分をロックすると、管理者が自分の画面から締め出され、解除する人が居なくなりうる。
	if *req.Locked && strings.EqualFold(actor, targetID) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "自分のアカウントはロックできません"})
		return
	}

	found, err := h.Store.SetAdminLock(c.Request.Context(), targetID, tenantID, *req.Locked, actor)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "ロックの変更に失敗しました"})
		return
	}
	if !found {
		// 他テナントの利用者と、存在しない利用者を区別しません。
		c.JSON(http.StatusNotFound, gin.H{"error": "ユーザーが見つかりません"})
		return
	}
	// この process では即時に効かせる（他の replica はキャッシュの TTL の 5 分以内）。
	if h.UserCache != nil {
		h.UserCache.Invalidate(targetID)
	}
	action := "user_unlock"
	if *req.Locked {
		action = "user_lock"
	}
	h.auditAdminUserAction(c, action, targetID, "")
	c.JSON(http.StatusOK, gin.H{"id": targetID, "is_locked": *req.Locked})
}

// ForcePasswordReset makes the user change their password at the next login.
// POST /api/v1/admin/users/:id/force-reset  (admin only)
//
// 画面の確認文どおり「次のログインで変更を求める」だけで、いまのセッションは切らない。
// 切りたいときはロックを使う。
func (h *UsersHandler) ForcePasswordReset(c *gin.Context) {
	targetID, tenantID, ok := adminTargetTenant(c)
	if !ok {
		return
	}
	found, err := h.Store.RequirePasswordChange(c.Request.Context(), targetID, tenantID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "パスワード変更の要求に失敗しました"})
		return
	}
	if !found {
		c.JSON(http.StatusNotFound, gin.H{"error": "ユーザーが見つかりません"})
		return
	}
	h.auditAdminUserAction(c, "password_reset_forced", targetID, "")
	c.JSON(http.StatusOK, gin.H{"id": targetID, "must_change_password": true})
}
