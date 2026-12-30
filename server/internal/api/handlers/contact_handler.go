package handlers

import (
	"log/slog"
	"net/http"
	"net/mail"
	"os"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"
)

// contactWarned は、同じ設定の誤りを一度だけログに出すための控え。
// GetContact は公開なので、呼ばれるたびに書くとログを埋められる。
var contactWarned sync.Map

func warnContactOnce(key, raw, msg string) {
	if _, seen := contactWarned.LoadOrStore(key+"="+raw, true); !seen {
		slog.Warn(msg, "env", key)
	}
}

// contactAddress は、画面に出す問い合わせ先を環境変数から読む。
//
// 未設定・読めない値・説明用のドメインは空にする。画面は空なら宛先を出さない。
// 以前は `support@…example.com` を固定で出していて、送っても誰にも届かなかった。
func contactAddress(key string) string {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return ""
	}
	a, err := mail.ParseAddress(raw)
	if err != nil {
		warnContactOnce(key, raw, "問い合わせ先をメールアドレスとして読めないので、画面には出しません")
		return ""
	}
	_, domain, _ := strings.Cut(strings.ToLower(a.Address), "@")
	if isReservedExampleDomain(domain) {
		warnContactOnce(key, raw, "問い合わせ先が説明用のドメインなので、画面には出しません")
		return ""
	}
	return a.Address
}

// isReservedExampleDomain は、メールの届かない予約済みドメイン（RFC 2606）か。
func isReservedExampleDomain(domain string) bool {
	for _, d := range []string{"example.com", "example.net", "example.org", "example", "invalid", "test"} {
		if domain == d || strings.HasSuffix(domain, "."+d) {
			return true
		}
	}
	return false
}

// GetContact は問い合わせ先を返す。申し込み画面も読むので認証は要らない。
// GET /api/v1/contact
func GetContact(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"support_email": contactAddress("SUPPORT_EMAIL"),
		"sales_email":   contactAddress("SALES_EMAIL"),
	})
}
