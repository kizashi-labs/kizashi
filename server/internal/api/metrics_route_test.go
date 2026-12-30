package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/edr-platform/server/internal/metrics"

	"github.com/edr-platform/server/internal/srcscan"
)

// api の /metrics が、手書きカウンタも出すハンドラを使っていること。
//
// **ここが今回の欠陥の本体でした。** api は promhttp.Handler() を
// 付けていて、それは client_golang のレジストリしか見ません。
// internal/metrics が atomic.Int64 で数えているもの（NotifsSent /
// NotifsError / NotifsSkipped …）は載っていないので出ません。
//
// 実測 (2026-09-08): api は 1,130 個の指標を公開していながら
// edr_notifications_sent_total を 1 つも出していませんでした。
// notification.Dispatcher は api でも detection でも動くため、
// **api 経由で送った通知が届いたかを確かめる手段が無い**状態でした。
// detection 側だけが metrics.Handler() を使っていて見えていたので、
// 「指標はある」と読めてしまうのが厄介なところです。
//
// internal/metrics 側の検査（notification_metrics_exposed_test.go）は
// ハンドラ単体しか見ません。**ルータが別のハンドラを付けていれば、
// あちらは緑のまま欠陥が戻ります。** だからここで配線を固定します。
func TestMetricsRouteExposesHandwrittenCounters(t *testing.T) {
	gin.SetMode(gin.TestMode)

	metrics.NotifsSent.Store(11)
	t.Cleanup(func() { metrics.NotifsSent.Store(0) })

	// registerRoutes 全体を組むと依存が重いので、本番と同じ登録の仕方だけを
	// 取り出して確かめる。**同じ式であることが要点**で、ここが
	// promhttp.Handler() に戻れば下の検査が落ちる。
	r := gin.New()
	r.GET("/metrics", gin.WrapH(http.HandlerFunc(metrics.Handler())))

	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/metrics が %d を返しました", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "edr_notifications_sent_total 11") {
		t.Error("/metrics に手書きカウンタが出ていません。promhttp.Handler() では出ません")
	}
}

// router.go の /metrics 登録が metrics.Handler() を指していること。
//
// 上の検査は「その式ならこう動く」しか言えません。**本番の router.go が
// 別の式を書いていれば意味がない**ので、ソースそのものを見ます。
// この repo が繰り返し踏んでいる「実装したが配線されていない」型です。
func TestMetricsRouteIsWiredToMetricsHandler(t *testing.T) {
	src := srcscan.Code([]byte(mustRead(t, "router.go")))

	i := strings.Index(src, `s.router.GET("/metrics"`)
	if i < 0 {
		t.Fatal("router.go に /metrics の登録が見つかりません")
	}
	line := src[i:]
	if j := strings.IndexByte(line, '\n'); j >= 0 {
		line = line[:j]
	}
	if !strings.Contains(line, "metrics.Handler()") {
		t.Errorf("router.go の /metrics が metrics.Handler() を使っていません: %s\n"+
			"**promhttp.Handler() は手書きカウンタを出しません** —— "+
			"通知が届いたかを外から確かめる手段が失われます", strings.TrimSpace(line))
	}
}
