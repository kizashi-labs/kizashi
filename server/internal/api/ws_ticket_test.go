package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/auth"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

// 台帳 P1-28: ログインのトークン（JWT）を URL で受けない。ヘッダを付けられない
// 接続は、ヘッダで認証した要求から出す使い捨てのチケットで繋ぐ。
func TestURLTokenIsRefusedAndTicketsAreSingleUse(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const secret = "test-ws-ticket-secret-0123456789abcd"
	now := time.Now()
	tok := func(userID, jti string) string {
		s, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
			"user_id": userID, "role": "analyst", "tenant_id": "00000000-0000-0000-0000-000000000001",
			"jti": jti, "iat": now.Add(-time.Minute).Unix(), "exp": now.Add(time.Hour).Unix(),
		}).SignedString([]byte(secret))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	cache := auth.NewUserStatusCache(nil)
	cache.RememberWithRole("u1", true, time.Time{}, "analyst")
	bl := auth.NewTokenBlocklist(nil)
	mw := authMiddleware(secret, bl, cache, nil)

	r := gin.New()
	r.POST("/api/v1/auth/ws-ticket", mw, wsTicketHandler)
	r.GET("/ws/alerts", mw, func(c *gin.Context) { c.String(http.StatusOK, c.GetString("user_id")) })
	r.GET("/api/v1/alerts", mw, func(c *gin.Context) { c.Status(http.StatusOK) })

	do := func(method, path, bearer string) (int, string) {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, nil)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		r.ServeHTTP(w, req)
		return w.Code, w.Body.String()
	}
	ticket := func(bearer string) string {
		code, body := do(http.MethodPost, "/api/v1/auth/ws-ticket", bearer)
		var resp struct {
			Ticket string `json:"ticket"`
		}
		if code != http.StatusOK || json.Unmarshal([]byte(body), &resp) != nil || resp.Ticket == "" {
			t.Fatalf("チケットを出せません: %d %s", code, body)
		}
		return resp.Ticket
	}

	jwt1 := tok("u1", "jti-1")
	if code, _ := do(http.MethodGet, "/ws/alerts?token="+jwt1, ""); code != http.StatusUnauthorized {
		t.Errorf("URL の JWT（?token=）が通ります: %d（want 401）", code)
	}
	if code, _ := do(http.MethodGet, "/api/v1/alerts?token="+jwt1, ""); code != http.StatusUnauthorized {
		t.Errorf("普通の API で URL の JWT が通ります: %d（want 401）", code)
	}
	if code, _ := do(http.MethodPost, "/api/v1/auth/ws-ticket", ""); code != http.StatusUnauthorized {
		t.Errorf("認証なしでチケットが出ます: %d", code)
	}

	tk := ticket(jwt1)
	if code, body := do(http.MethodGet, "/ws/alerts?ticket="+tk, ""); code != http.StatusOK || body != "u1" {
		t.Errorf("チケットで WebSocket の口に入れません: %d %q", code, body)
	}
	if code, _ := do(http.MethodGet, "/ws/alerts?ticket="+tk, ""); code != http.StatusUnauthorized {
		t.Errorf("使ったチケットが 2 回目も通ります: %d（want 401）", code)
	}
	tk2 := ticket(jwt1)
	if code, _ := do(http.MethodGet, "/api/v1/alerts?ticket="+tk2, ""); code != http.StatusUnauthorized {
		t.Errorf("普通の API でチケットが通ります: %d（want 401）", code)
	}

	// 出した後にログアウトされたら、チケットも通さない（元のトークンの jti で確かめ直す）
	jwt2 := tok("u1", "jti-2")
	tk3 := ticket(jwt2)
	bl.MarkRevoked("jti-2", now.Add(time.Hour))
	if code, _ := do(http.MethodGet, "/ws/alerts?ticket="+tk3, ""); code != http.StatusUnauthorized {
		t.Errorf("ログアウトしたトークンで出したチケットが通ります: %d（want 401）", code)
	}
}
