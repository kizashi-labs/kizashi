package middleware_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/edr-platform/server/internal/api/middleware"
	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus"
)

// **404 の URL が Prometheus のラベルにならないこと。**
//
// `c.FullPath()` は一致するルートが無いとき空を返します。そこで生の
// URL に差し替えていたため、**存在しない URL を叩くたびに新しい系列が
// できました**。prometheus の client は系列を解放しないので、プロセスが
// 生きている間だけ増え続けます。この経路には**認証もレート制限も
// かかりません**。
//
// **本物の `middleware.MetricsMiddleware()` を叩き、本物の
// `edr_http_requests_total` の系列数を数えます。** 同じ規則をテスト側で
// 書き直すと、検査しているのが自分の写しになり、middleware を壊しても
// 緑のままになります。
//
// 件数ではなく**系列数**を数えます。リクエストを N 回投げれば counter が
// 増えるのは正常で、**問題なのはラベルの組み合わせが増えること**です。
func TestUnmatchedPathsCollapseToOneSeries(t *testing.T) {
	gin.SetMode(gin.TestMode)

	before := seriesOf(t, "edr_http_requests_total")

	r := gin.New()
	r.Use(middleware.MetricsMiddleware())
	r.GET("/api/v1/alerts/:id", func(c *gin.Context) { c.Status(http.StatusOK) })

	unmatched := []string{
		"/wp-admin/setup.php",
		"/.env",
		"/phpmyadmin/index.php",
		"/actuator/health",
		"/.git/config",
		"/vendor/phpunit/eval-stdin.php",
	}
	for _, u := range unmatched {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, u, nil))
	}

	after := seriesOf(t, "edr_http_requests_total")
	grew := after - before
	if grew > 1 {
		t.Fatalf("存在しない URL %d 通りで系列が %d 増えました（before=%d after=%d）。"+
			"生の URL が path ラベルに入っています",
			len(unmatched), grew, before, after)
	}
}

// 一致するルートはこれまで通り**型で記録される**こと。
//
// 上のテストだけだと、path を常に定数にしても緑になります ——
// それだと HTTP の計測が使い物にならないので、両方を縛ります。
func TestMatchedRoutesStillRecordTheirPattern(t *testing.T) {
	gin.SetMode(gin.TestMode)

	before := seriesOf(t, "edr_http_requests_total")

	r := gin.New()
	r.Use(middleware.MetricsMiddleware())
	r.GET("/probe/cardinality/:id", func(c *gin.Context) { c.Status(http.StatusOK) })

	for _, id := range []string{"a", "b", "c", "d"} {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/probe/cardinality/"+id, nil))
	}

	if grew := seriesOf(t, "edr_http_requests_total") - before; grew != 1 {
		t.Fatalf("同じルートへ 4 通りの id で系列が %d 増えました。1 であるべきです"+
			"（:id が展開されてラベルに入っていませんか）", grew)
	}
}

func seriesOf(t *testing.T, name string) int {
	t.Helper()
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatalf("集められません: %v", err)
	}
	for _, mf := range mfs {
		if mf.GetName() == name {
			return len(mf.GetMetric())
		}
	}
	return 0
}
