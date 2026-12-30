package detection

import (
	"context"
	"log/slog"
	"time"

	"github.com/edr-platform/server/internal/notification"
	"github.com/edr-platform/server/internal/safego"
)

// AlertNotifier は新しいアラートを外部チャンネルへ流す先。
//
// `*notification.Dispatcher` を直に持たずインタフェースにしてあるのは、
// **通知が呼ばれることを DB も SMTP も無しで確かめられるようにする**ため
// です。呼ばれていないことに気づけなかったのが今回の欠陥そのものなので、
// 検査を軽くしておくことに意味があります。
type AlertNotifier interface {
	Notify(ctx context.Context, alert *notification.AlertNotification) notification.NotifyResult
}

// SetNotifier wires an external-channel notifier into this pipeline.
// Call before Start(); nil disables notifications.
//
// ★ これが無いと、**このパイプラインが作ったアラートは一通も通知されない。**
//
// ## 同じことが抑制で一度起きている
//
// `SetSuppressionMatcher` のコメントに書かれている話とまったく同じ型です。
// P4-6 (#647) で DB Sigma ルールの所有権が server-api に移り、リアルタイムの
// アラートはほぼ全部この AlertPipeline が作るようになりました。ところが
// **通知を呼ぶコードは server-detect の Engine に残ったままでした。**
// アラートを作る側と通知を出す側が入れ替わったのに、結線が移らなかった。
//
// 2026-09-06 の実測:
//
//	直近 24h の severity 8 以上のアラート … 79 件
//	同じ期間に出た通知               … 11 件  (Engine が作った少数のぶんだけ)
//
// 画面にはアラートが並ぶので、**壊れていること自体が見えません。**
//
// ## なぜ insertAlert から呼ぶのか
//
// `insertAlert` が「アラート生成の唯一の絞り」で、Sigma / IOC / ユーザー定義
// ルール / UEBA の経路がすべてそこを通ります（`INSERT INTO alerts` は
// この package に 1 か所しかありません）。呼び出し側それぞれに置くと、
// **経路が増えたときに今回と同じ抜け方をします。**
func (p *AlertPipeline) SetNotifier(n AlertNotifier) {
	p.notifier = n
}

// notifyAlertThreshold は通知にかける下限。
//
// server-detect の Engine が `alert.Severity >= 5` で判定しているのに
// 揃えてあります。**ここを上げると、二つのサービスが同じアラートに対して
// 違う判断をします** —— 送信先ごとの絞りは `MinSeverity`（チャンネル設定）
// が持っており、そちらが運用者から見える唯一の弁です。
const notifyAlertThreshold = 5

// notifyAlertCreated は保存できたアラートを外部チャンネルへ流す。
//
// 送信は別の goroutine で、**呼び出し元とは別の context** で行います。
// イベント処理の ctx はハンドラが戻ると取り消されるので、そのまま渡すと
// SMTP / HTTP を送信の途中で切ります（engine.go の `sendNotification` が
// 同じ理由で `context.Background()` を使っています）。
//
// 通知に失敗してもアラートの保存は巻き戻しません。**送れなかったことと
// 検知しなかったことは別**です。
func (p *AlertPipeline) notifyAlertCreated(alertID string, params insertAlertParams) {
	if p.notifier == nil || params.Severity < notifyAlertThreshold {
		return
	}
	// 重複排除がまとめるはずの 2 件目以降は、ここでは送らず続報に畳む。
	// **群の最初の 1 件は必ず通る**（notify_gate.go）。
	if p.foldNotification(alertID, params) {
		return
	}
	n := &notification.AlertNotification{
		AlertID:   alertID,
		Title:     params.Title,
		Severity:  params.Severity,
		Status:    params.Status,
		Hostname:  params.Hostname,
		RuleName:  params.RuleName,
		Summary:   params.Description,
		CreatedAt: time.Now(),
	}
	safego.Go("detection.AlertPipeline.notifyAlertCreated", func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		r := p.notifier.Notify(ctx, n)
		// 送信先が 1 つも無いのは「チャンネル未設定」と「読み出しに失敗して
		// 空一覧になった」の両方で起きます。どちらも黙って 0 件になるので、
		// 数だけでも残しておかないと後から区別できません。
		if r.Eligible == 0 {
			slog.Debug("alert_pipeline: 対象の通知チャンネルがありません",
				"alert", alertID, "severity", params.Severity)
		}
	})
}
