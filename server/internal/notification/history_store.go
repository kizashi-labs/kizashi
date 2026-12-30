package notification

import (
	"context"

	"github.com/edr-platform/server/internal/store"
)

// StoreHistoryRecorder は `notification_history` に書く `HistoryRecorder`。
//
// **`store.NotificationHistoryStore.Insert` は前から在りましたが、呼ぶ
// コードがありませんでした。** `notification_history.go` には
//
//	// （検査を書こうとして、この経路が一度も通らないことに気づきました。）
//
// というコメントが残っており、気づかれていたのに書き手が足されないまま
// でした。ここが唯一の橋です。
//
// ## 置き場所について
//
// 最初これを `internal/store` に置こうとして、**import 循環で落ちました。**
// `internal/notification` は既に `internal/store` を引いています
// （`webhook.go` / `email_notifier.go`）。`store/*.go` 側だけを見て
// 「notification を import していないから逆向きにできる」と判断したのが
// 誤りでした —— **依存は両方向を見ないと分かりません。**
//
// 記録先をインタフェース (`HistoryRecorder`) で受ける形は残してあります。
// 送信の検査が DB を要らずに書けるので、そちらに意味があります。
type StoreHistoryRecorder struct {
	store *store.NotificationHistoryStore
}

func NewStoreHistoryRecorder(db *store.DB) *StoreHistoryRecorder {
	return &StoreHistoryRecorder{store: store.NewNotificationHistoryStore(db)}
}

// Record は送信 1 件ぶんの結末を残す。
//
// `Status` は `sent` / `failed` の 2 値だけです —— `notification_history` の
// CHECK が `status = ANY (ARRAY['sent','failed'])` で縛っており、**他の
// 綴りは 23514 で拒否されて行が残りません**（記録したつもりで空になる）。
func (r *StoreHistoryRecorder) Record(ctx context.Context, e HistoryEntry) error {
	return r.store.Insert(ctx, &store.NotificationHistoryEntry{
		AlertID:     e.AlertID,
		ChannelID:   e.ChannelID,
		ChannelName: e.ChannelName,
		ChannelType: e.ChannelType,
		Subject:     e.Subject,
		Body:        e.Body,
		Status:      e.Status,
		ErrorMsg:    e.ErrorMsg,
		TenantID:    e.TenantID,
	})
}
