package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 通知の結果が /metrics に出ること。
//
// **カウンタを増やしても、出す経路が無ければ外からは何も分かりません。**
// 実測 (2026-09-08): api は 1,130 個の指標を公開していながら
// edr_notifications_sent_total を 1 つも出していませんでした。
// promhttp.Handler() は client_golang のレジストリしか見ず、ここの
// atomic.Int64 は載っていないためです。dispatcher.go は api でも
// detection でも動くので、**api 経由で送った通知だけが観測できない**
// 状態でした。
//
// 遮断 (Skipped) はさらに見えませんでした。#991 で NotifyResult に
// 足しましたが指標が無く、遮断器が働いても外からは「静か」としか
// 見えません。**送れていないのに、送る相手がいないのと区別が付かない。**
func TestNotificationCountersAreExposed(t *testing.T) {
	NotifsSent.Store(7)
	NotifsError.Store(3)
	NotifsSkipped.Store(5)
	t.Cleanup(func() {
		NotifsSent.Store(0)
		NotifsError.Store(0)
		NotifsSkipped.Store(0)
	})

	rec := httptest.NewRecorder()
	Handler()(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()

	for _, want := range []string{
		"edr_notifications_sent_total 7",
		"edr_notifications_errors_total 3",
		"edr_notifications_skipped_total 5",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics に %q がありません。**カウンタを増やしても外から見えません** —— "+
				"通知が届いたかどうかを確かめる手段が無くなります", want)
		}
	}

	// 出力そのものが空になっていないことも確かめる。上の 3 つだけを見ると、
	// ハンドラが壊れて「3 行しか出さない」状態でも通ってしまう。
	if n := strings.Count(body, "\n"); n < 50 {
		t.Errorf("/metrics の出力が %d 行しかありません。ハンドラが壊れている可能性があります", n)
	}
}

// Handler() が promhttp 側の指標も出すこと。
//
// api の /metrics を promhttp.Handler() からこちらへ寄せたので、
// **client_golang に登録された指標が落ちていないこと**を確かめる。
// 落ちていれば、今まで見えていたダッシュボードが静かに空になる。
func TestHandlerAlsoServesRegistryMetrics(t *testing.T) {
	rec := httptest.NewRecorder()
	Handler()(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()

	// go_* は client_golang の既定コレクタが必ず出す。これが無ければ
	// DefaultGatherer の出力が丸ごと落ちている。
	if !strings.Contains(body, "go_goroutines") {
		t.Error("/metrics に go_goroutines がありません。DefaultGatherer の出力が落ちています —— " +
			"promhttp で見えていた指標が失われます")
	}
}
