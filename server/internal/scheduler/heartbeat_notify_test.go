package scheduler

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/notification"

	"github.com/edr-platform/server/internal/srcscan"
)

// **端末が落ちたことを、誰にも伝えていませんでした。**
//
// 実測 (2026-09-29, 検証EC2, 直近 30 日):
//
//	出自 heartbeat  severity 8   7 件 / 端末 4 台
//	対応する通知                 **全期間で 0 件**
//
// チャンネルの下限は 8 なので、繋げば届きます。30 日で 7 件なので量も
// 問題になりません（`status = 'online'` の端末が落ちた瞬間にだけ通り、
// 直後に status が変わるため、1 回の離脱につき 1 件です）。

type recordingNotifier struct {
	mu   sync.Mutex
	sent []*notification.AlertNotification
}

func (r *recordingNotifier) Notify(_ context.Context, n *notification.AlertNotification) notification.NotifyResult {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sent = append(r.sent, n)
	return notification.NotifyResult{Eligible: 1, Sent: 1}
}
func (r *recordingNotifier) EnabledChannels() int { return 1 }
func (r *recordingNotifier) FailedChannels() int  { return 0 }

func (r *recordingNotifier) wait(t *testing.T) []*notification.AlertNotification {
	t.Helper()
	// 送信は goroutine なので、届くまで待ちます。**固定の sleep は使いません**
	// —— 遅い機で落ち、速い機で無駄に待ちます。
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		n := len(r.sent)
		r.mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*notification.AlertNotification, len(r.sent))
	copy(out, r.sent)
	return out
}

// オフラインアラートを作ったら、必ず通知が出ること。
func TestOfflineAlertIsNotified(t *testing.T) {
	rec := &recordingNotifier{}
	m := &HeartbeatMonitor{notifier: rec}

	m.notifyOffline("11111111-1111-1111-1111-111111111111",
		"エージェントオフライン: web-01", "5 分以上ハートビートがありません", "web-01")

	sent := rec.wait(t)
	if len(sent) != 1 {
		t.Fatalf("送信 %d 件、期待 1 件。**端末が落ちたことが誰にも伝わりません** "+
			"—— 実測では 30 日で 7 件の sev8 に対し通知は 0 件でした", len(sent))
	}
	got := sent[0]
	if got.AlertID != "11111111-1111-1111-1111-111111111111" {
		t.Errorf("AlertID = %q。**空だと notification_history から"+
			"どの端末の離脱か引けません**", got.AlertID)
	}
	if got.Severity != 8 {
		t.Errorf("Severity = %d, 期待 8。**チャンネルの下限が 8 なので、"+
			"下げると 1 通も届きません**", got.Severity)
	}
	if got.Hostname != "web-01" {
		t.Errorf("Hostname = %q, 期待 web-01", got.Hostname)
	}
	if !strings.Contains(got.Title, "オフライン") {
		t.Errorf("Title = %q。オフラインと分かる必要があります", got.Title)
	}
}

// notifier が nil でも落ちないこと。**通知を差し込まない構成が壊れると、
// 検知そのものが止まります。**
func TestOfflineAlertSurvivesNilNotifier(t *testing.T) {
	m := &HeartbeatMonitor{}
	m.notifyOffline("x", "t", "d", "h") // panic しなければよい
}

// **結線されていること自体を留めます。** インタフェースを足しただけで
// `main.go` が渡さなければ、通知は 1 通も出ません —— この repo で
// 繰り返している「読み出しだけ配線されて書き手がいない」の裏返しです。
func TestMainWiresTheNotifier(t *testing.T) {
	body, err := srcscan.ReadCode("../../cmd/api/main.go")
	if err != nil {
		t.Fatalf("main.go を読めません: %v", err)
	}
	if !strings.Contains(body, "NewHeartbeatMonitor(pool).WithNotifier(") {
		t.Error("main.go が HeartbeatMonitor に notifier を渡していません。" +
			"**型は何も言わず、nil のまま静かに通知 0 件になります**")
	}
}

// アラートの作成と通知が、同じ関数から出ていること。
// **片方だけ残ると、また「書いたのに誰も知らない」に戻ります。**
func TestCreateOfflineAlertCallsNotify(t *testing.T) {
	body, err := srcscan.ReadCode("heartbeat_monitor.go")
	if err != nil {
		t.Fatalf("読めません: %v", err)
	}
	i := strings.Index(body, "func (m *HeartbeatMonitor) createOfflineAlert")
	if i < 0 {
		t.Fatal("createOfflineAlert が見つかりません。走査が壊れています")
	}
	j := strings.Index(body[i:], "\n}")
	if j < 0 {
		t.Fatal("createOfflineAlert の終端が見つかりません")
	}
	fn := body[i : i+j]
	if !strings.Contains(fn, "m.notifyOffline(") {
		t.Error("createOfflineAlert が notifyOffline を呼んでいません。" +
			"**アラートは残り、通知だけが消えます**")
	}
	if !strings.Contains(fn, "RETURNING id") {
		t.Error("INSERT が id を返していません。**通知に AlertID が載らず、" +
			"notification_history から引けなくなります**")
	}
}
