package middleware

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/edr-platform/server/internal/notification"
)

// captureSlog は既定のロガーをバッファへ向ける。
func captureSlog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

// 閾値より長くかかる経路を 1 本だけ持つルータ。
func slowRouter(t *testing.T, threshold, work time.Duration) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(SlowQueryLogger(threshold))
	h := func(c *gin.Context) {
		time.Sleep(work)
		c.Status(http.StatusOK)
	}
	r.GET("/api/v1/alerts/stats", h)
	r.GET("/ws/alerts", h)
	return r
}

// ★**WebSocket の寿命はスロークエリではない。**
//
// この見張りは `c.Next()` の前後を測るので、アップグレードした接続では
// 接続が生きていた時間がそのまま出る。実測 (2026-11-17、検証 EC2、24 時間) で
// 全 13 件のうち 5 件（38%）が `/ws/` で、最長は `10分5秒` だった。
// 遅延を追うときに最初に読む信号の 4 割が偽物だった。
func TestWebSocketHandshakeIsNotLoggedAsASlowQuery(t *testing.T) {
	buf := captureSlog(t)
	r := slowRouter(t, 20*time.Millisecond, 60*time.Millisecond)

	req := httptest.NewRequest(http.MethodGet, "/ws/alerts", nil)
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "keep-alive, Upgrade") // トークンの一覧でも拾う
	r.ServeHTTP(httptest.NewRecorder(), req)

	if strings.Contains(buf.String(), "スロークエリ検出") {
		t.Errorf("アップグレードした接続を遅いクエリとして出している:\n%s", buf.String())
	}
}

// ★**除外しすぎない。** 普通の要求が遅いことは、今までどおり出る。
// 「0 件になった」と「見張りを殺した」を区別するために、同じ条件で両方測る。
func TestOrdinarySlowRequestIsStillLogged(t *testing.T) {
	buf := captureSlog(t)
	r := slowRouter(t, 20*time.Millisecond, 60*time.Millisecond)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/alerts/stats", nil)
	r.ServeHTTP(httptest.NewRecorder(), req)

	out := buf.String()
	if !strings.Contains(out, "スロークエリ検出") {
		t.Fatalf("遅い要求が出ていない（見張りが死んでいる）:\n%s", out)
	}
	if !strings.Contains(out, "/api/v1/alerts/stats") {
		t.Errorf("経路が出ていない:\n%s", out)
	}
}

// ★**実測した 5 件は WebSocket ではなく SSE だった。**
//
// `/ws/alerts` と `/ws/cloud` は名前が `/ws/` でも `notification.WebSocketHub`
// の SSE で、握手のヘッダを持たない。最初の版はここを「WebSocket のヘッダを
// 付けた非ストリームのハンドラ」で試験していたので緑になり、**本番の 5 件には
// 1 件も効いていなかった**（レビューで指摘された）。
//
// だからこの検査は**本番のハンドラそのもの**を通す。真似のハンドラを置くと、
// 真似の方だけが正しくなる（[[feedback_test_fixture_must_copy_real_event]]）。
func TestTheProductionSSEStreamIsNotLoggedAsASlowQuery(t *testing.T) {
	buf := captureSlog(t)
	gin.SetMode(gin.TestMode)

	hub := notification.NewWebSocketHub(nil, nil) // NATS 無しでも SSE は開く
	r := gin.New()
	r.Use(SlowQueryLogger(20 * time.Millisecond))
	r.GET("/ws/cloud", func(c *gin.Context) {
		hub.HandleCloudEvents(c.Writer, c.Request, "00000000-0000-0000-0000-000000000001")
	})

	// 閾値より長く開けてから、利用者が閉じたのと同じように ctx を切る。
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest(http.MethodGet, "/ws/cloud", nil).WithContext(ctx)
	go func() { time.Sleep(80 * time.Millisecond); cancel() }()
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("Content-Type = %q。本番のハンドラが SSE でなくなったら、この検査の前提が崩れる", ct)
	}
	if strings.Contains(buf.String(), "スロークエリ検出") {
		t.Errorf("SSE の接続時間を遅いクエリとして出している:\n%s", buf.String())
	}
}

// `/ws/` という名前ではなく**握手のヘッダ**で判断していること。
// 経路名で除外すると、別名の WebSocket（`/api/v1/live/...` など）が漏れ、
// `/ws/` という名前の普通の API が黙る。
func TestTheDecisionIsMadeOnTheHandshakeHeadersNotThePath(t *testing.T) {
	cases := []struct {
		name, upgrade, connection string
		want                      bool
	}{
		{"握手", "websocket", "Upgrade", true},
		{"一覧の中の Upgrade", "WebSocket", "keep-alive, upgrade", true},
		{"Upgrade だけで Connection が無い", "websocket", "", false},
		{"別の upgrade 先", "h2c", "Upgrade", false},
		{"普通の要求", "", "", false},
	}
	for _, c := range cases {
		req := httptest.NewRequest(http.MethodGet, "/ws/alerts", nil)
		if c.upgrade != "" {
			req.Header.Set("Upgrade", c.upgrade)
		}
		if c.connection != "" {
			req.Header.Set("Connection", c.connection)
		}
		if got := isWebSocketHandshake(req); got != c.want {
			t.Errorf("%s: isWebSocketHandshake = %v、期待 %v", c.name, got, c.want)
		}
	}
	if isWebSocketHandshake(nil) {
		t.Error("nil の要求を握手と答えている")
	}
}
