package metrics

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// 同じ名前の指標を、手書きの出力とレジストリの両方から出さないこと。
//
// 両方から出すと Prometheus は別の系列として取り込み、sum() が 2 倍になる。
// edr_http_requests_total がそうなっていて、エラー率の分母が倍だったので、
// EDRHighAPIErrorRate（5% 超）は 10% を超えないと鳴らなかった（2026-12-23 に発見）。
func TestEachMetricIsExposedOnce(t *testing.T) {
	HTTPRequestsTotal.WithLabelValues("GET", "/t", "200").Inc()
	rec := httptest.NewRecorder()
	Handler()(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if n := strings.Count(rec.Body.String(), "# TYPE edr_http_requests_total "); n != 1 {
		t.Errorf("edr_http_requests_total が %d 回出ています（1 回であるべき）", n)
	}

	// ほかの指標は、値が付くまで /metrics に出ないものがあるので、宣言どうしを比べる。
	src, err := srcscan.ReadCode("metrics.go")
	if err != nil {
		t.Fatal(err)
	}
	names := func(pattern string) map[string]bool {
		out := map[string]bool{}
		for _, m := range regexp.MustCompile(pattern).FindAllStringSubmatch(src, -1) {
			out[m[1]] = true
		}
		if len(out) < 5 {
			t.Fatalf("%s が %d 件しか見つかりません。走査が壊れています", pattern, len(out))
		}
		return out
	}
	registered := names(`Name:\s*"(edr_[a-z0-9_]+)"`)
	for name := range names(`# TYPE (edr_[a-z0-9_]+)`) {
		if registered[name] {
			t.Errorf("%s を手書きの出力とレジストリの両方で出しています", name)
		}
	}
}
