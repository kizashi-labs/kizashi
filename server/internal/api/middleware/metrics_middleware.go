package middleware

import (
	"strconv"
	"time"

	"github.com/edr-platform/server/internal/metrics"
	"github.com/gin-gonic/gin"
)

// unmatchedPath は、どのルートにも一致しなかったリクエストの path ラベルです。
//
// **固定文字列であることが要件です。** ここを可変にすると、基数が
// 外から制御できるものに戻ります。
const unmatchedPath = "<unmatched>"

// MetricsMiddleware records HTTP request metrics using Prometheus counters and histograms.
func MetricsMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		path := c.FullPath()
		if path == "" {
			// **生の URL をラベルにしないこと。**
			//
			// `FullPath` が空になるのは一致するルートが無いとき（404）だけです。
			// ここで `c.Request.URL.Path` を入れると、**存在しない URL を叩くたびに
			// 新しい系列ができます**。prometheus の client は系列を解放しないので、
			// プロセスが生きている間だけ増え続けます。
			//
			// 1 URL あたり約 14 系列（counter 1 + histogram は DefBuckets 11
			// + _sum + _count）。10 万通りで約 140 万系列になります。
			//
			// **この経路には認証もレート制限もかかりません。** この middleware は
			// `r.Use` で全体に掛かり、認証より前です。レート制限は `auth` /
			// `protected` のグループ単位なので、**どのグループにも入らない 404 は
			// 無制限**です。攻撃と呼べるほどのことをしなくても、普通の脆弱性
			// スキャンで起きます。
			//
			// 「404 がどの URL に来たか」はラベルではなくログで追います。
			// `StructuredLogger` が同じ chain に入っています。
			path = unmatchedPath
		}
		clientCtx := c.Request.Context()
		c.Next()
		duration := time.Since(start).Seconds()
		status := strconv.Itoa(recordedStatus(clientCtx, c.Writer.Status()))
		metrics.HTTPRequestsTotal.WithLabelValues(c.Request.Method, path, status).Inc()
		// 開いたままの接続は、応答時間に入れない（件数には数える）。入れると画面を
		// 開いて閉じるだけで EDRAPIHighLatency（p95 > 2 秒）の値が上がる
		// （実測 2026-12-23: /ws/alerts は 13 件で平均 16.7 秒、p95 は 8.75 秒）。
		if !staysOpen(c) {
			metrics.HTTPRequestDuration.WithLabelValues(c.Request.Method, path).Observe(duration)
		}
	}
}
