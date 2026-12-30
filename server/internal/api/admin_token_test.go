package api

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// 公開版（Kizashi）は certificates_routes_test.go を同梱しないが、テナント分離の試験
// （ws_stream_tenant_routes_test.go）はこのトークンを使うので、別のファイルに置く。

// adminToken mints a token the router's auth middleware accepts, with the admin
// role the certificate group requires.
func adminToken(t *testing.T) string {
	t.Helper()
	claims := jwt.MapClaims{
		"user_id":   "admin",
		"role":      "admin",
		"tenant_id": "00000000-0000-0000-0000-000000000001",
		"exp":       time.Now().Add(time.Hour).Unix(),
	}
	signed, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte("router-itest-secret"))
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return signed
}
