package notification

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/srcscan"
)

// **送信に失敗しても、webhook の URL をエラーに載せない。**
//
// 受信 webhook（Slack・Teams）は URL そのものが書き込みの鍵。`http.Client` の
// エラー（`*url.Error`）は送信先の URL を丸ごと含むので、`%w` で包むとログに鍵が残る。
// 実測 (2026-12-04, 検証EC2): Slack への送信が 30 秒で時間切れになり、api のログに
// webhook URL がそのまま 1 行出た（台帳 P4-18 の実機確認で見つけた）。

const testWebhookPath = "/services/T000/B000/testSECRETtoken"

func slowServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestSenderTimeoutDoesNotLeakWebhookURL(t *testing.T) {
	srv := slowServer(t)
	senders := map[string]Sender{
		"slack": NewSlackSender(srv.URL + testWebhookPath),
		"teams": NewTeamsSender(srv.URL + testWebhookPath),
	}
	for name, s := range senders {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		err := s.Send(ctx, &AlertNotification{AlertID: "a", Title: "t", Severity: 9, CreatedAt: time.Now()})
		cancel()
		if err == nil {
			t.Fatalf("%s: 時間切れになりませんでした", name)
		}
		if strings.Contains(err.Error(), "testSECRETtoken") || strings.Contains(err.Error(), "/services/") {
			t.Errorf("%s: エラーに webhook URL の鍵が残っています: %v", name, err)
		}
		// 時間切れの見分けは残す（呼び手が使う）。
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s: errors.Is(DeadlineExceeded) が効きません: %v", name, err)
		}
	}
}

// URL の鍵を持つ送り先へ送る出口が、どれも urlredact を通すこと。
// 新しい出口を足したときに、素の err を包んで戻すのを止める。
func TestWebhookSendErrorsAreRedacted(t *testing.T) {
	for file, want := range map[string]int{
		"slack.go":                          1,
		"teams.go":                          1,
		"email.go":                          1, // webhook チャネル
		"webhook.go":                        2, // 配信とテスト配信
		"../scheduler/darkweb_scheduler.go": 1,
		"../scheduler/daily_briefing_scheduler.go": 2,
	} {
		src, err := srcscan.ReadCode(file)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Count(src, "urlredact.Err(err)"); got < want {
			t.Errorf("%s: urlredact.Err を通す出口が %d か所（want %d 以上）。送信先 URL の鍵がログか記録に残ります", file, got, want)
		}
	}
}
