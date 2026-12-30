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
	"github.com/prometheus/client_golang/prometheus"
)

// 相手が切った要求を 5xx に数えないこと。サーバ自身の失敗は 5xx のまま数えること。
// 本物の HTTP サーバと接続を使う（切断が文脈に伝わるところまで確かめるため）。
func TestClientDisconnectIsNotCountedAsServerError(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(old)

	started := make(chan struct{}, 1)
	done := make(chan struct{}, 1)
	fail := func(c *gin.Context) { c.JSON(http.StatusInternalServerError, gin.H{"error": "x"}) }

	r := gin.New()
	r.Use(func(c *gin.Context) { c.Next(); done <- struct{}{} })
	r.Use(RequestID(), StructuredLogger(), MetricsMiddleware())
	// 相手が切るまで待つ問い合わせ。
	r.GET("/cc/aborted", func(c *gin.Context) {
		started <- struct{}{}
		<-c.Request.Context().Done()
		fail(c)
	})
	r.GET("/cc/failed", fail)
	// サーバ側の期限切れ。
	r.GET("/cc/timeout", func(c *gin.Context) {
		ctx, cancel := context.WithTimeout(c.Request.Context(), time.Millisecond)
		defer cancel()
		<-ctx.Done()
		fail(c)
	})
	// 文脈を差し替えて、終わりに cancel() する内側のミドルウェア。
	r.GET("/cc/inner-cancel", func(c *gin.Context) {
		ctx, cancel := context.WithCancel(c.Request.Context())
		defer cancel()
		c.Request = c.Request.WithContext(ctx)
		c.Next()
	}, fail)
	srv := httptest.NewServer(r)
	defer srv.Close()

	for _, tc := range []struct{ path, want string }{
		{"/cc/aborted", "499"},
		{"/cc/failed", "500"},
		{"/cc/timeout", "500"},
		{"/cc/inner-cancel", "500"},
	} {
		before, _ := requestSamples(t, tc.path)
		ctx, cancel := context.WithCancel(context.Background())
		if tc.path == "/cc/aborted" {
			go func() { <-started; cancel() }()
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+tc.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp, err := http.DefaultClient.Do(req); err == nil {
			_ = resp.Body.Close()
		}
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: 要求が終わりません", tc.path)
		}
		cancel()

		if got := statusesOf(t, tc.path); len(got) != 1 || got[0] != tc.want {
			t.Errorf("%s: 数えた状態は %v です（%s であるべき）", tc.path, got, tc.want)
		}
		// 固まった api に相手が諦めた場合を、遅さの警報で拾うため。
		if after, _ := requestSamples(t, tc.path); after-before != 1 {
			t.Errorf("%s: 応答時間に %d 件入りました（1 件であるべき）", tc.path, after-before)
		}
	}

	for _, line := range strings.Split(logs.String(), "\n") {
		if strings.Contains(line, "path=/cc/aborted") {
			if !strings.Contains(line, "level=WARN") || !strings.Contains(line, "status=499") ||
				!strings.Contains(line, "handler_status=500") {
				t.Errorf("切断の記録が違います: %s", line)
			}
		}
		if strings.Contains(line, "path=/cc/failed") && !strings.Contains(line, "level=ERROR") {
			t.Errorf("本物の失敗が ERROR ではありません: %s", line)
		}
	}
	if !strings.Contains(logs.String(), "path=/cc/aborted") {
		t.Error("切断された要求の記録がありません")
	}
}

// statusesOf は、その経路の要求数に付いた status ラベルを返す。
func statusesOf(t *testing.T, path string) []string {
	t.Helper()
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatalf("集められません: %v", err)
	}
	var out []string
	for _, mf := range mfs {
		if mf.GetName() != "edr_http_requests_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			labels := map[string]string{}
			for _, l := range m.GetLabel() {
				labels[l.GetName()] = l.GetValue()
			}
			if labels["path"] == path {
				out = append(out, labels["status"])
			}
		}
	}
	return out
}
