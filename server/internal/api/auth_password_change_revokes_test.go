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

// パスワードを変えた時刻より前に発行されたトークンは、認証のミドルウェアで断る
// （台帳 P1-26）。以前は is_active しか見ず、再設定しても既存のセッション
// （乗っ取りなら攻撃者のもの）が期限の 24 時間まで使えた。
func TestAuthMiddlewareRejectsTokensIssuedBeforePasswordChange(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const secret = "test-middleware-secret-0123456789abcdef"
	now := time.Now()
	sign := func(userID string, iat time.Time) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
			"user_id": userID, "role": "analyst", "tenant_id": "00000000-0000-0000-0000-000000000001",
			"jti": "j-" + userID + iat.Format("150405"),
			"iat": iat.Unix(), "exp": iat.Add(24 * time.Hour).Unix(),
		})
		s, err := tok.SignedString([]byte(secret))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	cache := auth.NewUserStatusCache(nil)
	cache.Remember("changed", true, now.Add(-10*time.Minute))
	cache.Remember("never", true, time.Time{})

	r := gin.New()
	r.GET("/x", authMiddleware(secret, auth.NewTokenBlocklist(nil), cache, nil), func(c *gin.Context) {
		c.Status(http.StatusOK)
	})
	do := func(tok string) int {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/x", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		r.ServeHTTP(w, req)
		return w.Code
	}
	for _, tc := range []struct {
		name string
		tok  string
		want int
	}{
		{"変える前に発行", sign("changed", now.Add(-time.Hour)), http.StatusUnauthorized},
		{"変えた後に発行", sign("changed", now.Add(-time.Minute)), http.StatusOK},
		{"一度も変えていない", sign("never", now.Add(-20*time.Hour)), http.StatusOK},
	} {
		if got := do(tc.tok); got != tc.want {
			t.Errorf("%s: %d（want %d）", tc.name, got, tc.want)
		}
	}
}
