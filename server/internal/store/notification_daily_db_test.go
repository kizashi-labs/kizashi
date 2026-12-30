package store_test

import (
	"context"
	"testing"

	"github.com/edr-platform/server/internal/store"
)

// **日×チャンネルの送信数と、その中の重複を数えること。**
//
// 2026-10-01 の実測では、Slack に届いた 8 通のうち 7 通が、重複排除が後で
// 統合したアラート（merged_into）の通知でした。チャンネルの総数だけでは、
// 「多い」は分かっても「同じことを何度も送っている」は分かりません。
//
// 重複は **重複排除そのものの判断（merged_into）** で数えます。間引きの式で
// 数え直すと、間引きが漏らした分が統計にも出ず、漏れに気づけません。
func TestNotificationStatsCountsDailyDuplicatesPerChannel(t *testing.T) {
	db := covTestDB(t)
	ctx := context.Background()
	const channel = "stats-daily-dup-probe"

	cleanup := func() {
		_, _ = db.Pool().Exec(ctx, `DELETE FROM alerts WHERE title LIKE 'stats-daily-dup-probe%'`)
		_, _ = db.Pool().Exec(ctx, `DELETE FROM notification_history WHERE channel_name = $1`, channel)
	}
	cleanup()
	t.Cleanup(cleanup)

	// 生き残り 1 件と、それに統合された 3 件。
	var keep string
	if err := db.Pool().QueryRow(ctx,
		`INSERT INTO alerts (severity, status, title) VALUES (10, 'open', 'stats-daily-dup-probe') RETURNING id::text`,
	).Scan(&keep); err != nil {
		t.Fatalf("alerts に入れられません: %v", err)
	}
	ids := []string{keep}
	for i := 0; i < 3; i++ {
		var id string
		if err := db.Pool().QueryRow(ctx,
			`INSERT INTO alerts (severity, status, title, merged_into)
			 VALUES (10, 'resolved', 'stats-daily-dup-probe (DB)', $1::uuid) RETURNING id::text`, keep,
		).Scan(&id); err != nil {
			t.Fatalf("alerts に入れられません: %v", err)
		}
		ids = append(ids, id)
	}

	h := store.NewNotificationHistoryStore(db)
	send := func(alertID, subject, status string) {
		t.Helper()
		if err := h.Insert(ctx, &store.NotificationHistoryEntry{
			AlertID: alertID, ChannelName: channel, ChannelType: "slack", Subject: subject, Status: status,
			TenantID: "00000000-0000-0000-0000-000000000001",
		}); err != nil {
			t.Fatalf("Insert: %v", err)
		}
	}
	for _, id := range ids {
		send(id, "probe", "sent")
	}
	send(keep, store.NotificationSummaryPrefix+"probe — 同じアラートがさらに 3 件", "sent")
	send("", "テスト送信", "sent")       // アラート起因でない
	send(ids[1], "probe", "failed") // 届いていない送信は数えない

	stats, err := h.Stats(ctx, "00000000-0000-0000-0000-000000000001", 7)
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	daily, ok := stats["daily_by_channel"].([]store.NotificationDailyChannel)
	if !ok {
		t.Fatalf("daily_by_channel がありません: %v", stats)
	}
	var got *store.NotificationDailyChannel
	for i := range daily {
		if daily[i].Channel == channel {
			if got != nil {
				t.Fatalf("同じ日・同じチャンネルが 2 行あります: %+v", daily)
			}
			got = &daily[i]
		}
	}
	if got == nil {
		t.Fatalf("%s の行がありません: %+v", channel, daily)
	}
	if got.Sent != 6 {
		t.Errorf("sent = %d、want 6（アラート 4 + 続報 1 + テスト送信 1。failed は数えない）", got.Sent)
	}
	if got.AlertSends != 5 {
		t.Errorf("alert_sends = %d、want 5（テスト送信は分母に入れない）", got.AlertSends)
	}
	if got.Duplicates != 3 {
		t.Errorf("duplicates = %d、want 3（merged_into のあるアラートの送信）", got.Duplicates)
	}
	if got.Summaries != 1 {
		t.Errorf("summaries = %d、want 1", got.Summaries)
	}
	if r, _ := stats["duplicate_ratio"].(float64); r <= 0 {
		t.Errorf("duplicate_ratio = %v。重複があるのに 0 です", stats["duplicate_ratio"])
	}
}
