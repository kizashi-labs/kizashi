package handlers

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/edr-platform/server/internal/store"
	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"
)

// rejectByPasswordPolicy は、利用者のパスワードを設定する**すべての口**で、
// 設定する前に呼びます。合わなければ 400、ポリシーを読めなければ 503 を
// 書いて true を返します（呼び出し側はそこで return）。
//
// ★以前は口ごとに判定がばらばらでした。管理画面のポリシー（password_policies）
// を見る口は 1 つも無く、ユーザー API の 2 つが旧表（最低 8 文字・数字必須）を
// 見ているだけで、招待の受諾・パスワード再設定・新規登録・管理者による作成と
// 再設定・自分での変更は、最低 8 文字か、何も見ていませんでした。
// `password_policy_enforced_test.go` が、新しい口がこれを飛ばすと落とします。
//
// ポリシーを読めないとき（DB の障害）は 503 で**設定を断ります**（既定で通すと、
// 管理者が決めた規則より緩く設定できてしまう）。同じ障害なら保存も失敗するので、
// 失うものはありません。ログインには関係しません。
// pool が nil（DB の無い構成）のときだけ、既定のポリシーで判定します。
func rejectByPasswordPolicy(c *gin.Context, pool *pgxpool.Pool, password string) bool {
	return rejectByPasswordPolicyFor(c, pool, "", password)
}

// rejectByPasswordPolicyForUser は**既にいる利用者**のパスワードを変えるときに
// 使います。ポリシーに加えて、その利用者の履歴（直近 N 回）とも比べます。
// 作成（まだ履歴が無い）は rejectByPasswordPolicy で足ります。
func rejectByPasswordPolicyForUser(c *gin.Context, pool *pgxpool.Pool, userID, password string) bool {
	return rejectByPasswordPolicyFor(c, pool, userID, password)
}

func rejectByPasswordPolicyFor(c *gin.Context, pool *pgxpool.Pool, userID, password string) bool {
	var err error
	switch {
	case pool == nil:
		var ps store.PasswordPolicyStore
		err = ps.Validate(password, store.DefaultPasswordPolicy())
	case userID != "":
		err = store.NewPasswordPolicyStoreWithPool(pool).CheckPasswordForUser(c.Request.Context(), userID, password)
	default:
		err = store.NewPasswordPolicyStoreWithPool(pool).CheckPassword(c.Request.Context(), password)
	}
	if err == nil {
		return false
	}
	var reused *store.ErrPasswordReused
	if errors.As(err, &reused) {
		c.JSON(http.StatusBadRequest, gin.H{
			"error":      reused.Error(),
			"violations": []string{reused.Error()},
		})
		return true
	}
	var pe *store.PasswordPolicyError
	if errors.As(err, &pe) {
		// error に理由まで入れます。新規登録・招待・再設定などの画面は error を
		// そのまま出すだけなので、理由が無いと何を直せばよいか分かりません。
		c.JSON(http.StatusBadRequest, gin.H{
			"error":      pe.Error(),
			"violations": pe.Violations,
		})
		return true
	}
	// 読めないのに通すと、どんな規則でも設定できてしまいます。
	slog.Error("パスワードポリシーを読めないため、パスワードの設定を断りました", "error", err)
	c.JSON(http.StatusServiceUnavailable, gin.H{"error": "パスワードポリシーを確認できないため、いまは設定できません"})
	return true
}
