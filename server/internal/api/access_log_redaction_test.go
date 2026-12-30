package api

// **アクセスログの整形が、トークンを伏せて・見た目を変えずに出すこと。**
//
// 伏せる関数（internal/redact）の試験が通っていても、**整形器が呼んで
// いなければ何も守らない**。配線をここで押さえる。
//
// ★見た目は**gin の既定の出力と突き合わせて**確かめる。桁の数を手で書くと
// 外れる（実際に 1 文字ずれた）。運用では `| <N>s |` を grep して遅い要求を
// 探しており（2026-11-12 に 38〜52 秒の要求をそれで見つけた）、列が崩れると
// その調査ができなくなる。

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

const accessLogJWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."

// logOnce は 1 回の要求を流してログの 1 行を返す。formatter が nil なら gin の既定。
func logOnce(t *testing.T, target string, formatter gin.LogFormatter) string {
	t.Helper()
	gin.SetMode(gin.TestMode)
	var buf bytes.Buffer
	r := gin.New()
	r.Use(gin.LoggerWithConfig(gin.LoggerConfig{Output: &buf, Formatter: formatter}))
	r.GET("/ws/alerts", func(c *gin.Context) { c.Status(http.StatusOK) })
	r.GET("/api/v1/ueba/summary", func(c *gin.Context) { c.Status(http.StatusOK) })
	req := httptest.NewRequest(http.MethodGet, target, nil)
	r.ServeHTTP(httptest.NewRecorder(), req)
	return buf.String()
}

// 時刻と所要は走行ごとに変わるので、比べる前に固定の印へ置き換える。
var (
	reStamp   = regexp.MustCompile(`\[GIN\] [0-9]{4}/[0-9]{2}/[0-9]{2} - [0-9]{2}:[0-9]{2}:[0-9]{2}`)
	reLatency = regexp.MustCompile(`\|\s*[0-9.]+(ns|µs|ms|s)\s*\|`)
)

func normalize(line string) string {
	line = reStamp.ReplaceAllString(line, "[GIN] <時刻>")
	line = reLatency.ReplaceAllString(line, "| <所要> |")
	return line
}

// ★**gin の既定と 1 文字も違わないこと**（伏せる必要のないクエリの場合）。
func TestAccessLogFormatterMatchesGinDefault(t *testing.T) {
	const target = "/api/v1/ueba/summary?hours=168"
	def := normalize(logOnce(t, target, nil))
	mine := normalize(logOnce(t, target, accessLogFormatter))
	if def != mine {
		t.Fatalf("gin の既定と見た目が違います。\n既定: %q\n自前: %q", def, mine)
	}
	if !strings.Contains(mine, "hours=168") {
		t.Errorf("無害なクエリが消えています: %s", mine)
	}
}

// 伏せる場合は、**クエリの値だけ**が違うこと（列の形は同じ）。
func TestAccessLogFormatterHidesOnlyTheTokenValue(t *testing.T) {
	target := "/ws/alerts?token=" + accessLogJWT
	def := normalize(logOnce(t, target, nil))
	mine := normalize(logOnce(t, target, accessLogFormatter))

	if !strings.Contains(def, "eyJ") {
		t.Fatalf("前提が崩れています（gin の既定が JWT を出していない）: %s", def)
	}
	if strings.Contains(mine, "eyJ") {
		t.Fatalf("自前の整形で JWT が残っています: %s", mine)
	}
	if !strings.Contains(mine, `"/ws/alerts?token=***"`) {
		t.Errorf("伏せた形になっていません: %s", mine)
	}
	// 既定の JWT を伏字へ置き換えると一致するはず（＝違いはそこだけ）
	want := strings.Replace(def, accessLogJWT, "***", 1)
	if want != mine {
		t.Errorf("クエリ以外にも違いがあります。\n既定(置換後): %q\n自前: %q", want, mine)
	}
}

// 運用の grep（`| <N>s |` の形）が当たること。
func TestAccessLogLatencyStaysGreppable(t *testing.T) {
	mine := logOnce(t, "/api/v1/ueba/summary?hours=168", accessLogFormatter)
	if !reLatency.MatchString(mine) {
		t.Errorf("所要時間の列が grep できる形ではありません: %s", mine)
	}
}
