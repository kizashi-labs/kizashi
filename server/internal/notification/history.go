package notification

import (
	"context"
	"log/slog"
)

// **送ったことを、誰も記録していませんでした。**
//
// `notification_history` に書く関数 (`store.NotificationHistoryStore.Insert`)
// は在りますが、**呼ぶコードが存在しません。** 参照は読み出しハンドラと
// 配線だけで、`notification_history.go` には以前から
//
//	// （検査を書こうとして、この経路が一度も通らないことに気づきました。）
//
// というコメントが残っていました。気づかれていたのに、書き手が足されない
// まま残っていたことになります。
//
// ## 何が起きるか
//
// 画面の「通知履歴」は、**送信の成否に関わらず永久に空**です。そして
// 送信の結末はどこにも残りません:
//
//	成功  slog.Debug（既定の log level では出力されない）
//	失敗  slog.Warn（出るが、ログを流し読みしない限り気づかない）
//
// **実際に困りました (2026-09-06)。** 「通知が届いているか」を確かめる
// のに、サーバ側に手がかりが何も無く、利用者に Gmail の受信箱を開いて
// もらうしかありませんでした。届いてはいましたが、**それを確かめる手段が
// 製品の中に無い**というのが問題です。
//
// この repo で繰り返している「読み出し側だけが配線されていて、書き手が
// いない」の一例です（`response_actions.success` が常に真で証拠能力が
// 無かった件と同種）。
//
// ## なぜインタフェースで受けるか
//
// `internal/notification` はいま `internal/metrics` にしか依存していない
// 軽い package です。ここから `internal/store` を引くと、送信の実装が
// 永続化の都合を抱えることになります。**記録先は呼び出し側が決めます。**

// HistoryRecorder は送信 1 件ぶんの結末を記録する。
//
// nil を渡してよい（記録しないだけ）。**ただし既定で nil にはしません**
// —— 記録が無い状態が、まさにこの型を足した理由です。
type HistoryRecorder interface {
	Record(ctx context.Context, e HistoryEntry) error
}

// HistoryEntry は1チャンネルへの送信の結末。
type HistoryEntry struct {
	// AlertID は、この通知の元になったアラート。
	//
	// **これが無いと「通知されなかったアラートはどれか」に答えられません。**
	// 実測 (2026-09-29, 検証EC2) で日次の点検は
	//
	//	下限以上のアラート(24h): 257   通知(24h): 254
	//
	// と出していましたが、**その 3 件を特定する手段がありませんでした。**
	// 件数の比較は「3 件落ちた」と「3 件落ちて 3 件重複した」を区別しません
	// —— CSPM webhook で踏んだのと同じ形です。
	//
	// 空でよい（アラート起因でない通知は列が NULL になります）。
	// `Notify` は `*AlertNotification` を受け取っており、**AlertID は
	// 最初から手元にありました。** 新しい問い合わせは足していません。
	AlertID     string
	ChannelID   string
	ChannelName string
	ChannelType string
	Subject     string
	Body        string
	// Status は "sent" か "failed"。**この2値しか許されません** ——
	// `notification_history_status_check` が
	// `status = ANY (ARRAY['sent','failed'])` で縛っています。
	// 他の綴りを書くと 23514 で落ち、行は残りません。
	Status   string
	ErrorMsg string
	// TenantID は送り先チャンネルの持ち主。Notify は同じテナントの
	// チャンネルにしか送らないので、元のアラートのテナントと同じです。
	// **履歴の一覧はこれで絞ります** —— 空だと記録は 23502 で落ちます。
	TenantID string
}

const (
	HistorySent   = "sent"
	HistoryFailed = "failed"
)

// WithHistory は記録先を差し込む。
func (d *Dispatcher) WithHistory(r HistoryRecorder) *Dispatcher {
	d.history = r
	return d
}

// record は結末を1件書く。**記録の失敗で送信を巻き戻したりはしません** ——
// 送ったものは送られています。ただし黙って捨てもしません。
func (d *Dispatcher) record(ctx context.Context, e HistoryEntry) {
	if d.history == nil {
		return
	}
	if err := d.history.Record(ctx, e); err != nil {
		// **ここを握り潰すと、元の欠陥に戻ります** —— 履歴が空なのが
		// 「送っていない」のか「書けていない」のか分からなくなる。
		slog.Warn("通知の履歴を残せませんでした。**画面の履歴は実際の送信より少なく見えます**",
			"channel", e.ChannelName, "status", e.Status, "error", err)
	}
}
