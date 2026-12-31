package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"
)

// 監視が無効（既定）なのに「稼働中」と答えないこと。
func TestDarkwebRuntimeFollowsTheSchedulerSwitch(t *testing.T) {
	for _, c := range []struct {
		name, enabled, proxy string
		wantEnabled, wantTor bool
	}{
		{"既定（未設定）", "", "", false, false},
		{"無効", "false", "", false, false},
		{"無効なら Tor の設定が残っていても動かない", "false", "socks5://tor:9050", false, false},
		{"有効・Tor なし", "true", "", true, false},
		{"有効・Tor あり", "true", "socks5://tor:9050", true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("DARKWEB_MONITOR_ENABLED", c.enabled)
			t.Setenv("TOR_PROXY_URL", c.proxy)
			enabled, tor := darkwebRuntime()
			if enabled != c.wantEnabled || tor != c.wantTor {
				t.Errorf("enabled=%v tor=%v, want %v %v", enabled, tor, c.wantEnabled, c.wantTor)
			}
		})
	}
}

// 応答の形（DB 込み）。無効のままなら enabled は false で返ること。
func TestDarkwebStatusReportsDisabled(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL が無いので飛ばします")
	}
	pool, err := pgxpool.New(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	gin.SetMode(gin.TestMode)
	s := &Server{pool: pool}
	r := gin.New()
	r.GET("/status", s.darkwebStatusHandler())

	for _, want := range []bool{false, true} {
		t.Setenv("DARKWEB_MONITOR_ENABLED", map[bool]string{true: "true", false: ""}[want])
		t.Setenv("TOR_PROXY_URL", "")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/status", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d: %s", w.Code, w.Body.String())
		}
		var got map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got["enabled"] != want || got["tor_configured"] != false {
			t.Errorf("enabled=%v tor_configured=%v, want %v false", got["enabled"], got["tor_configured"], want)
		}
		if _, ok := got["total_monitors"]; !ok {
			t.Error("件数の欄がありません")
		}
	}
}
