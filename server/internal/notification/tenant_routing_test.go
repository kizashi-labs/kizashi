package notification

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// 通知は、アラートと同じテナントのチャンネルにだけ届くこと（migration 497）。
//
// 以前は有効なチャンネル全部へ全テナントのアラートを送っていたので、テナントの
// admin が Slack を 1 つ登録すれば、他社のアラート（件名・ホスト名・ルール名）を
// 受け取れた。

func countingServer(t *testing.T) (*httptest.Server, *int32) {
	t.Helper()
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&n, 1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv, &n
}

const (
	tenantA = "aaaaaaaa-0000-0000-0000-000000000001"
	tenantB = "bbbbbbbb-0000-0000-0000-000000000002"
)

func tenantDispatcher(t *testing.T) (*Dispatcher, *int32, *int32, *int32) {
	t.Helper()
	a, na := countingServer(t)
	b, nb := countingServer(t)
	def, nd := countingServer(t)
	d := NewDispatcher("https://dash.local")
	d.LoadChannels([]ChannelConfig{
		{ID: "a", Name: "a", Type: ChannelWebhook, Config: map[string]string{"webhook_url": a.URL}, Enabled: true, MinSeverity: 1, TenantID: tenantA},
		{ID: "b", Name: "b", Type: ChannelWebhook, Config: map[string]string{"webhook_url": b.URL}, Enabled: true, MinSeverity: 1, TenantID: tenantB},
		// 497 より前の行（テナント無し）は既定テナントのもの。
		{ID: "d", Name: "d", Type: ChannelWebhook, Config: map[string]string{"webhook_url": def.URL}, Enabled: true, MinSeverity: 1},
	})
	return d, na, nb, nd
}

func alertFor(tenant string) *AlertNotification {
	return &AlertNotification{AlertID: "x", Title: "t", Severity: 9, Status: "open", CreatedAt: time.Now(), TenantID: tenant}
}

func TestAnAlertOnlyReachesItsOwnTenantsChannels(t *testing.T) {
	d, na, nb, nd := tenantDispatcher(t)
	r := d.Notify(context.Background(), alertFor(tenantA))
	if r.Eligible != 1 || r.Sent != 1 {
		t.Errorf("送信対象 %d / 送信 %d（どちらも 1 であるべき）", r.Eligible, r.Sent)
	}
	if atomic.LoadInt32(na) != 1 {
		t.Error("自テナントのチャンネルに届いていません")
	}
	if atomic.LoadInt32(nb) != 0 || atomic.LoadInt32(nd) != 0 {
		t.Errorf("他テナントのチャンネルに届いています（B %d 件、既定 %d 件）", *nb, *nd)
	}
}

func TestAnAlertWithNoKnownTenantGoesToTheDefaultTenantOnly(t *testing.T) {
	d, na, nb, nd := tenantDispatcher(t)
	d.Notify(context.Background(), alertFor(""))
	if atomic.LoadInt32(nd) != 1 {
		t.Error("テナントの分からない通知が既定テナントのチャンネルに届いていません")
	}
	if atomic.LoadInt32(na)+atomic.LoadInt32(nb) != 0 {
		t.Error("テナントの分からない通知が他テナントのチャンネルに届いています（全チャンネルに撒いてはいけない）")
	}
}

func TestTheTenantIsLookedUpFromTheAlertWhenNotGiven(t *testing.T) {
	d, na, nb, _ := tenantDispatcher(t)
	var asked string
	d.TenantOf = func(_ context.Context, alertID string) string {
		asked = alertID
		return tenantB
	}
	n := alertFor("")
	n.AlertID = "alert-7"
	d.Notify(context.Background(), n)
	if asked != "alert-7" {
		t.Errorf("TenantOf に渡ったアラート ID が %q です", asked)
	}
	if atomic.LoadInt32(nb) != 1 || atomic.LoadInt32(na) != 0 {
		t.Errorf("引いたテナントのチャンネルに届いていません（A %d 件、B %d 件）", *na, *nb)
	}

	// プレイブックの通知も、発火元のアラートのテナントへ。
	if err := d.NotifyTextFor(context.Background(), "alert-8", "msg", 9); err != nil {
		t.Fatalf("NotifyTextFor: %v", err)
	}
	if asked != "alert-8" || atomic.LoadInt32(nb) != 2 || atomic.LoadInt32(na) != 0 {
		t.Errorf("プレイブックの通知がアラートのテナントへ届いていません（A %d 件、B %d 件）", *na, *nb)
	}
}
