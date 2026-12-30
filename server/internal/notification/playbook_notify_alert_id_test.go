package notification

import (
	"context"
	"testing"
)

// **プレイブックの通知が、元のアラートの ID を名乗ること。**
//
// 以前 NotifyTextFor は AlertID を固定の "playbook" にしていた。
// notification_history.alert_id は uuid 列なので INSERT が 22P02 で毎回落ち、
// プレイブックの通知は履歴に 1 件も残らなかった（2026-10-14 検証EC2）。
// 同じ値で「詳細を見る」は /alerts/playbook（存在しない画面）を指していた。
func TestPlaybookNotificationCarriesTheRealAlertID(t *testing.T) {
	rec := &fakeRecorder{}
	d := NewDispatcher("https://example.test").WithHistory(rec)
	s := &fakeSender{typeID: ChannelEmail}
	d.register("TEST-Mail", 1, s)

	const alertID = "0b6f3c1e-8a52-4d1e-9a51-2f0f4f3c9e11"
	if err := d.NotifyTextFor(context.Background(), alertID, "隔離しました", 9); err != nil {
		t.Fatalf("NotifyTextFor: %v", err)
	}
	if len(rec.entries) != 1 {
		t.Fatalf("記録 %d 件、want 1", len(rec.entries))
	}
	if got := rec.entries[0].AlertID; got != alertID {
		t.Errorf("履歴の alert_id = %q, want %q。**uuid 列に入らない値だと履歴が残りません**", got, alertID)
	}
	n := s.last.Load()
	if n == nil {
		t.Fatal("送信されていません")
	}
	if want := "https://example.test/alerts/" + alertID; n.DashboardURL != want {
		t.Errorf("リンク = %q, want %q", n.DashboardURL, want)
	}
}

// **アラート起因でない通知（定期レポートなど）は alert_id を空にする。**
// 空は history_store で NULL になる。リンクは /alerts/ ではなくプレイブック一覧へ。
func TestTextNotificationWithoutAlertHasNoAlertID(t *testing.T) {
	rec := &fakeRecorder{}
	d := NewDispatcher("https://example.test").WithHistory(rec)
	s := &fakeSender{typeID: ChannelEmail}
	d.register("TEST-Mail", 1, s)

	if err := d.NotifyText(context.Background(), "週次レポート", 5); err != nil {
		t.Fatalf("NotifyText: %v", err)
	}
	if len(rec.entries) != 1 || rec.entries[0].AlertID != "" {
		t.Fatalf("履歴 = %+v, want alert_id 空の 1 件", rec.entries)
	}
	if n := s.last.Load(); n == nil || n.DashboardURL != "https://example.test/playbooks" {
		t.Errorf("リンク = %v, want https://example.test/playbooks", n)
	}
}
