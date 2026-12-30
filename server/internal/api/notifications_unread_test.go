package api

import (
	"strings"
	"testing"
	"time"
)

// ベルは `items` を新しい順に並べて出す。警報とインシデントが混ざっても
// 時刻で並ぶこと、同時刻でも並びが揺れないこと、上限で切れることを見る。
func TestMergeNotificationItemsNewestFirst(t *testing.T) {
	base := time.Date(2026, 12, 14, 3, 0, 0, 0, time.UTC)
	alerts := []notificationItem{
		alertNotificationItem("a1", "古い警報", "web-01", 9, base.Add(-2*time.Hour)),
		alertNotificationItem("a2", "新しい警報", "", 10, base),
	}
	incidents := []notificationItem{
		incidentNotificationItem("i1", "中ほどのインシデント", "open", 8, base.Add(-1*time.Hour)),
		incidentNotificationItem("i0", "同時刻のインシデント", "open", 8, base),
	}

	got := mergeNotificationItems(-1, alerts, incidents)
	var ids []string
	for _, it := range got {
		ids = append(ids, it.ID)
	}
	want := "alert:a2,incident:i0,incident:i1,alert:a1"
	if strings.Join(ids, ",") != want {
		t.Fatalf("並びが違います: %s（期待 %s）", strings.Join(ids, ","), want)
	}

	if n := len(mergeNotificationItems(2, alerts, incidents)); n != 2 {
		t.Fatalf("上限 2 で %d 件返りました", n)
	}
	// 何も無いときは null ではなく空の配列（画面は配列として読む）。
	if empty := mergeNotificationItems(-1); empty == nil || len(empty) != 0 {
		t.Fatalf("空のときに空の配列を返していません: %#v", empty)
	}
}

// 警報とインシデントの id は別の表なので、種類を前に付けて区別する。
// 画面の既読（ブラウザに保存）はこの id で覚えるので、混ざると片方の既読が
// もう片方に移る。リンク先は詳細の画面（一覧ではなく）。
func TestNotificationItemsCarryKindAndDetailLink(t *testing.T) {
	at := time.Now()
	a := alertNotificationItem("x", "t", "host-1", 9, at)
	i := incidentNotificationItem("x", "t", "open", 9, at)
	if a.ID == i.ID {
		t.Fatalf("警報とインシデントの id が同じになっています: %s", a.ID)
	}
	if a.Link != "/alerts/x" || i.Link != "/incidents/x" {
		t.Fatalf("リンク先が詳細ではありません: %s / %s", a.Link, i.Link)
	}
	if a.Type != "alert_critical" || i.Type != "incident_created" {
		t.Fatalf("画面のアイコン分けの型が違います: %s / %s", a.Type, i.Type)
	}
	if !strings.Contains(a.Message, "host-1") {
		t.Fatalf("警報の説明に端末名がありません: %s", a.Message)
	}
}
