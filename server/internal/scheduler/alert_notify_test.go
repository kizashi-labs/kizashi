package scheduler

import (
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/notification"
	"github.com/edr-platform/server/internal/srcscan"
)

// 自前で alerts を書くスケジューラに、通知の後段を付けた（台帳 P4-18）。
//
// 実測 (2026-12-04, 検証EC2): 繋いだ 4 本（cert_expiry・mdm_credential_expiry・
// retro_ioc・retro_rule）は直近 30 日に 1 件も書いていない。だから「今の量」では
// なく、**書くときに何が起きるか**をここで固定する。

// waitN は n 件届くまで待つ。送信は goroutine なので、待たずに数えると 0 件になる。
func (r *recordingNotifier) waitN(t *testing.T, n int) []*notification.AlertNotification {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		got := len(r.sent)
		r.mu.Unlock()
		if got >= n {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	// 余計に届いていないことも見るので、少しだけ待ち足す。
	time.Sleep(50 * time.Millisecond)
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*notification.AlertNotification, len(r.sent))
	copy(out, r.sent)
	return out
}

func TestSendAlertNotificationSendsOne(t *testing.T) {
	rec := &recordingNotifier{}
	sendAlertNotification(rec, "test", &notification.AlertNotification{AlertID: "a-1", Severity: 9, Title: "t"})
	got := rec.waitN(t, 1)
	if len(got) != 1 || got[0].AlertID != "a-1" || got[0].Status != "open" || got[0].CreatedAt.IsZero() {
		t.Fatalf("通知が 1 件・中身どおりに届いていません: %+v", got)
	}
}

func TestSendAlertNotificationWithoutNotifierDoesNotPanic(t *testing.T) {
	sendAlertNotification(nil, "test", &notification.AlertNotification{AlertID: "a"})
	var b *alertNotifyBatch
	b.add(&notification.AlertNotification{})
	b.flush()
	newAlertNotifyBatch(nil, "t", "t", 3).add(&notification.AlertNotification{})
}

// **遡及の走査は 1 回で数百件になりうる。** そのまま送ると数百回 Slack が鳴る。
// 上位 retroNotifyPerPass 件を個別に、残りは件数と最大深刻度で 1 通にまとめる。
func TestRetroBatchSendsTopAndOneSummary(t *testing.T) {
	rec := &recordingNotifier{}
	b := newAlertNotifyBatch(rec, "test", "遡及IOC照合", 3)
	sevs := []int{5, 10, 3, 9, 7, 9, 4} // 7 件
	for i, s := range sevs {
		b.add(&notification.AlertNotification{AlertID: string(rune('a' + i)), Severity: s, TenantID: "t1"})
	}
	b.flush()

	got := rec.waitN(t, 4)
	if len(got) != 4 {
		t.Fatalf("通知が %d 通（want 個別 3 ＋ まとめ 1）", len(got))
	}
	var individual []int
	var summary *notification.AlertNotification
	for _, n := range got {
		if n.AlertID == "" {
			summary = n
			continue
		}
		individual = append(individual, n.Severity)
	}
	sort.Sort(sort.Reverse(sort.IntSlice(individual)))
	if len(individual) != 3 || individual[0] != 10 || individual[1] != 9 || individual[2] != 9 {
		t.Errorf("個別に送ったのが深刻度の上位ではありません: %v", individual)
	}
	if summary == nil {
		t.Fatal("まとめの 1 通がありません。残りの 4 件が誰にも知らされません")
	}
	// 残りは 5,7,3,4 → 最大 7。まとめの深刻度が低すぎるとチャンネルの下限で落ちる。
	if summary.Severity != 7 || !strings.Contains(summary.Title, "4 件") || summary.TenantID != "t1" {
		t.Errorf("まとめの中身が違います: %+v", summary)
	}

	// flush 後は空。次の走査に前の分を持ち越さない。
	b.flush()
	if again := rec.waitN(t, 5); len(again) != 4 {
		t.Errorf("2 回目の flush で %d 通になりました（持ち越し）", len(again))
	}
}

// **まとめはテナントごと。** Dispatcher はアラートと同じテナントのチャンネルにだけ
// 送る（migration 497）。混ぜると、あるテナントの Slack に他社の件数が載る。
func TestRetroBatchKeepsTenantsApart(t *testing.T) {
	rec := &recordingNotifier{}
	b := newAlertNotifyBatch(rec, "test", "遡及ルール照合", 1)
	b.add(&notification.AlertNotification{AlertID: "a1", Severity: 9, TenantID: "A"})
	b.add(&notification.AlertNotification{AlertID: "a2", Severity: 8, TenantID: "A"})
	b.add(&notification.AlertNotification{AlertID: "b1", Severity: 6, TenantID: "B"})
	b.flush()

	got := rec.waitN(t, 3)
	if len(got) != 3 {
		t.Fatalf("通知が %d 通（want A 個別 1 ＋ A まとめ 1 ＋ B 個別 1）", len(got))
	}
	for _, n := range got {
		if n.AlertID == "" && n.TenantID != "A" {
			t.Errorf("まとめのテナントが違います: %+v", n)
		}
		if n.AlertID == "b1" && n.TenantID != "B" {
			t.Errorf("B のアラートが B 以外で送られています: %+v", n)
		}
	}
}

// 少なければ間引かない（まとめを送らない）。
func TestRetroBatchUnderLimitSendsNoSummary(t *testing.T) {
	rec := &recordingNotifier{}
	b := newAlertNotifyBatch(rec, "test", "遡及IOC照合", 3)
	b.add(&notification.AlertNotification{AlertID: "a", Severity: 9})
	b.add(&notification.AlertNotification{AlertID: "b", Severity: 9})
	b.flush()
	got := rec.waitN(t, 2)
	if len(got) != 2 {
		t.Fatalf("通知が %d 通（want 2）", len(got))
	}
	for _, n := range got {
		if n.AlertID == "" {
			t.Errorf("上限に届いていないのにまとめを送っています: %+v", n)
		}
	}
}

// 書き手が通知を呼び、本番で通知先を渡していること。どちらかが欠けると、上の
// 試験が緑のまま本番では届かない（この台帳が繰り返し見てきた形）。
func TestSchedulerAlertWritersAreWiredToNotifier(t *testing.T) {
	writers := map[string]string{
		"cert_expiry_checker.go":           `sendAlertNotification(c.notifier, "CertExpiryChecker"`,
		"mdm_credential_expiry_checker.go": `sendAlertNotification(c.notifier, "MDMCredentialExpiryChecker"`,
		"retro_ioc_hunter.go":              `h.batch.add(retroAlertNotification(`,
		"retro_rule_hunter.go":             `h.batch.add(retroAlertNotification(`,
	}
	for file, call := range writers {
		src, err := srcscan.ReadCode(file)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(src, call) {
			t.Errorf("%s が作ったアラートを通知に渡していません（%s が無い）", file, call)
		}
	}
	// retro は走査ごとに溜めて送る。flush が外れると 1 通も出ない。
	for _, file := range []string{"retro_ioc_hunter.go", "retro_rule_hunter.go"} {
		src, err := srcscan.ReadCode(file)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(src, "defer h.batch.flush()") {
			t.Errorf("%s が走査の終わりに通知を送っていません", file)
		}
	}

	wiring := map[string][]string{
		"../../cmd/api/main.go": {
			"NewCertExpiryChecker(pool, nc).WithNotifier(dispatcher)",
			"NewMDMCredentialExpiryChecker(pool, nc).WithNotifier(dispatcher)",
			"NewRetroIOCHunter(pool, nc, 30, 6*time.Hour).WithNotifier(dispatcher)",
		},
		"../../cmd/detection/main.go": {
			"NewRetroRuleHunter(pool, ruleEngine, 24, time.Hour).WithNotifier(dispatcher)",
		},
	}
	for file, wants := range wiring {
		src, err := srcscan.ReadCode(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range wants {
			if !strings.Contains(src, w) {
				t.Errorf("%s が通知先を渡していません: %s", file, w)
			}
		}
	}
}
