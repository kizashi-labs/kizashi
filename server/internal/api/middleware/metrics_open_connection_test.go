package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"github.com/edr-platform/server/internal/notification"
)

// 開いたままの接続（SSE・WebSocket）の寿命を、応答時間に入れないこと。
// 入れると、画面を開いて閉じるだけで EDRAPIHighLatency が鳴る。件数には数え、
// 普通の要求と、流し始める前に断った要求は、今までどおり応答時間に入る。
// SSE は本番のハンドラを通す（真似のハンドラだと、真似の方だけが正しくなる）。
func TestOpenConnectionsAreNotCountedAsResponseTime(t *testing.T) {
	gin.SetMode(gin.TestMode)
	hub := notification.NewWebSocketHub(nil, nil)
	r := gin.New()
	r.Use(MetricsMiddleware())
	r.GET("/t/sse", func(c *gin.Context) {
		hub.HandleCloudEvents(c.Writer, c.Request, "00000000-0000-0000-0000-000000000001")
	})
	r.GET("/t/ws", func(c *gin.Context) { c.Status(http.StatusOK) })
	r.GET("/t/api", func(c *gin.Context) { c.Status(http.StatusOK) })
	r.GET("/t/denied", func(c *gin.Context) { c.JSON(http.StatusUnauthorized, gin.H{"error": "x"}) })

	for _, tc := range []struct {
		path      string
		handshake bool
		durations uint64
	}{
		{"/t/sse", false, 0},
		{"/t/ws", true, 0},
		{"/t/api", false, 1},
		{"/t/denied", false, 1},
	} {
		beforeTime, beforeCount := requestSamples(t, tc.path)
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		req := httptest.NewRequest(http.MethodGet, tc.path, nil).WithContext(ctx)
		if tc.handshake {
			req.Header.Set("Upgrade", "websocket")
			req.Header.Set("Connection", "Upgrade")
		}
		r.ServeHTTP(httptest.NewRecorder(), req)
		cancel()

		afterTime, afterCount := requestSamples(t, tc.path)
		if got := afterTime - beforeTime; got != tc.durations {
			t.Errorf("%s: 応答時間に %d 件入りました（%d 件であるべき）", tc.path, got, tc.durations)
		}
		if got := afterCount - beforeCount; got != 1 {
			t.Errorf("%s: 件数が %v 増えました（1 であるべき）", tc.path, got)
		}
	}
}

// requestSamples は、その経路の応答時間の標本数と、要求の件数を返す。
func requestSamples(t *testing.T, path string) (durations uint64, requests float64) {
	t.Helper()
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatalf("集められません: %v", err)
	}
	for _, mf := range mfs {
		for _, m := range mf.GetMetric() {
			if !hasPathLabel(m, path) {
				continue
			}
			switch mf.GetName() {
			case "edr_http_request_duration_seconds":
				durations += m.GetHistogram().GetSampleCount()
			case "edr_http_requests_total":
				requests += m.GetCounter().GetValue()
			}
		}
	}
	return durations, requests
}

func hasPathLabel(m *dto.Metric, path string) bool {
	for _, l := range m.GetLabel() {
		if l.GetName() == "path" && l.GetValue() == path {
			return true
		}
	}
	return false
}
