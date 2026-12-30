package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/auth"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

// 台帳 P1-27:
//   - MFA の途中のトークン（role=pre_auth）は、認証のミドルウェアで断る
//   - 役割はトークンに焼き込んだ値ではなく、いまの DB の値を使う
func TestAuthMiddlewareRejectsPreAuthAndUsesTheCurrentRole(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const secret = "test-role-secret-0123456789abcdef"
	now := time.Now()
	sign := func(userID, role string) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
			"user_id": userID, "role": role, "tenant_id": "00000000-0000-0000-0000-000000000001",
			"jti": "j-" + userID + role, "iat": now.Add(-time.Minute).Unix(), "exp": now.Add(time.Hour).Unix(),
		})
		s, err := tok.SignedString([]byte(secret))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	cache := auth.NewUserStatusCache(nil)
	cache.RememberWithRole("demoted", true, time.Time{}, "viewer")
	cache.RememberWithRole("mfa-user", true, time.Time{}, "admin")
	cache.Remember("unknown-role", true, time.Time{}) // 役割が分からない（fail-open 相当）

	r := gin.New()
	mw := authMiddleware(secret, auth.NewTokenBlocklist(nil), cache, nil)
	r.GET("/whoami", mw, func(c *gin.Context) {
		role, _ := c.Get("user_role")
		c.String(http.StatusOK, "%v", role)
	})
	r.GET("/admin-only", mw, adminMiddleware(), func(c *gin.Context) { c.Status(http.StatusOK) })
	do := func(path, tok string) (int, string) {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		r.ServeHTTP(w, req)
		return w.Code, w.Body.String()
	}

	if code, _ := do("/whoami", sign("mfa-user", "pre_auth")); code != http.StatusUnauthorized {
		t.Errorf("MFA の途中のトークン（pre_auth）が通ります: %d（want 401）", code)
	}
	if code, body := do("/whoami", sign("demoted", "admin")); code != http.StatusOK || body != "viewer" {
		t.Errorf("閲覧者に下げた人のトークンが %q として通ります（code %d、want viewer）", body, code)
	}
	if code, _ := do("/admin-only", sign("demoted", "admin")); code != http.StatusForbidden {
		t.Errorf("閲覧者に下げた人が、古いトークンで管理者の口を通ります: %d（want 403）", code)
	}
	if code, body := do("/whoami", sign("unknown-role", "analyst")); code != http.StatusOK || body != "analyst" {
		t.Errorf("DB の役割が分からないときはトークンの役割を使う: got %q（code %d）", body, code)
	}
}
