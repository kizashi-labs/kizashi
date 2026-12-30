package api

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// threatHuntingUnimplemented は、自動ハントとハンティングノートブックの
// 宛先が返す答えです。
//
// **1 つにまとめてあるのは、片方だけ作り物に戻せないようにするため**です
// （automation_enhanced_handler.go と同じ考え方）。以前の仮置きは、
// 実行していないのに `{"status":"queued"}`、消していないのに 204 を
// 返していました。画面は「受け付けた」「消した」と読みます。
//
// 501 は frontend/lib/api.ts で「障害」としては扱われず、再試行も促しません。
func threatHuntingUnimplemented(what string) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.JSON(http.StatusNotImplemented, gin.H{
			"error":         what + "は未実装です。保存する場所も実行する仕組みもサーバにありません",
			"unimplemented": true,
		})
	}
}
