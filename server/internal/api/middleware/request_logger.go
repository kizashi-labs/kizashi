package middleware

import (
	"log/slog"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/edr-platform/server/internal/redact"
)

// StructuredLogger logs HTTP requests with structured fields.
func StructuredLogger() gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		path := c.Request.URL.Path
		query := c.Request.URL.RawQuery

		clientCtx := c.Request.Context()
		c.Next()

		latency := time.Since(start)
		written := c.Writer.Status()
		status := recordedStatus(clientCtx, written)
		requestID, _ := c.Get(RequestIDKey)

		attrs := []slog.Attr{
			slog.Int("status", status),
			slog.String("method", c.Request.Method),
			slog.String("path", path),
			slog.Duration("latency", latency),
			slog.String("ip", c.ClientIP()),
			slog.String("request_id", requestID.(string)),
		}
		if status != written {
			// ハンドラが書いた状態も残す。本物の失敗と重なったときに辿れるように。
			attrs = append(attrs, slog.Int("handler_status", written))
		}
		if query != "" {
			// ★**生のクエリを入れない。** WebSocket のトークンがここに入る
			// （`/ws/alerts?token=<JWT>`）。実測 (2026-11-12): api のログに
			// 有効な管理者 JWT が平文で残っていた。
			attrs = append(attrs, slog.String("query", redact.Query(query)))
		}
		if len(c.Errors) > 0 {
			attrs = append(attrs, slog.String("errors", c.Errors.String()))
		}

		level := slog.LevelInfo
		if status >= 500 {
			level = slog.LevelError
		} else if status >= 400 {
			level = slog.LevelWarn
		}

		slog.LogAttrs(c.Request.Context(), level, "HTTP request", attrs...)
	}
}
