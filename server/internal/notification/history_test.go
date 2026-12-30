package notification

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type fakeRecorder struct {
	entries []HistoryEntry
	err     error
}

func (f *fakeRecorder) Record(_ context.Context, e HistoryEntry) error {
	f.entries = append(f.entries, e)
	return f.err
}

// **既存の `fakeSender` と `register` を使います**（notify_text_test.go）。
// 自前のスタブを足すと `Sender` の実装が2つになり、インタフェースが
// 変わったときに両方直す必要が出ます。
func dispatcherWith(t *testing.T, rec HistoryRecorder, sendErr error) *Dispatcher {
	t.Helper()
	d := NewDispatcher("https://example.test").WithHistory(rec)
	d.register("TEST-Mail", 5, &fakeSender{err: sendErr, typeID: ChannelEmail})
	return d
}

// **送ったことが残ること。**
//
// `notification_history` に書く関数は前から在りましたが、**呼ぶコードが
// 存在しませんでした。** 画面の履歴は送信の成否に関わらず永久に空で、
// 2026-09-06 に「通知が届いたか」を確かめようとして、サーバ側に手がかりが
// 何も無いことが分かりました。
func TestASuccessfulSendIsRecorded(t *testing.T) {
	rec := &fakeRecorder{}
	d := dispatcherWith(t, rec, nil)

	d.Notify(context.Background(), &AlertNotification{
		AlertID: "a1", Title: "テスト", Severity: 9,
	})

	if len(rec.entries) != 1 {
		t.Fatalf("記録 %d 件、want 1。**送ったのに何も残っていません**", len(rec.entries))
	}
	e := rec.entries[0]
	if e.Status != HistorySent {
		t.Errorf("status = %q, want %q", e.Status, HistorySent)
	}
	if e.ChannelName != "TEST-Mail" || e.Subject != "テスト" {
		t.Errorf("記録の中身が足りません: %+v", e)
	}
}

// **失敗も残ること。** 失敗が残らないと、「送っていない」と
// 「送ろうとして落ちた」が区別できません。
func TestAFailedSendIsRecordedWithTheReason(t *testing.T) {
	rec := &fakeRecorder{}
	d := dispatcherWith(t, rec, errors.New("535 authentication failed"))

	d.Notify(context.Background(), &AlertNotification{
		AlertID: "a2", Title: "テスト", Severity: 9,
	})

	if len(rec.entries) != 1 {
		t.Fatalf("記録 %d 件、want 1", len(rec.entries))
	}
	e := rec.entries[0]
	if e.Status != HistoryFailed {
		t.Errorf("status = %q, want %q", e.Status, HistoryFailed)
	}
	if !strings.Contains(e.ErrorMsg, "535") {
		t.Errorf("理由が残っていません: %q。**「送っていない」と"+
			"「送ろうとして落ちた」が区別できません**", e.ErrorMsg)
	}
}

// **status は 2 値だけ。**
//
// `notification_history_status_check` が `status = ANY (ARRAY['sent','failed'])`
// で縛っています。他の綴りを書くと 23514 で拒否され、**行が残りません** ——
// つまり記録したつもりで空のままになります。
func TestOnlySentAndFailedAreEverWritten(t *testing.T) {
	for _, tc := range []struct {
		name    string
		sendErr error
		want    string
	}{
		{"成功", nil, "sent"},
		{"失敗", errors.New("x"), "failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &fakeRecorder{}
			d := dispatcherWith(t, rec, tc.sendErr)
			d.Notify(context.Background(), &AlertNotification{
				AlertID: "a", Title: "t", Severity: 9,
			})
			if len(rec.entries) != 1 || rec.entries[0].Status != tc.want {
				t.Errorf("status = %v, want %q", rec.entries, tc.want)
			}
		})
	}
}

// **記録の失敗で送信を巻き戻さないこと。** 送ったものは送られています。
// ただし黙って捨てもしません（`record` が Warn を出します）。
func TestARecorderFailureDoesNotBreakSending(t *testing.T) {
	rec := &fakeRecorder{err: errors.New("db down")}
	d := dispatcherWith(t, rec, nil)

	r := d.Notify(context.Background(), &AlertNotification{
		AlertID: "a3", Title: "テスト", Severity: 9,
	})

	if r.Sent != 1 {
		t.Errorf("Sent = %d, want 1。**記録できないことを送信の失敗に"+
			"すり替えています**", r.Sent)
	}
}

// **記録先が無くても落ちないこと。** 既定で nil にはしませんが、
// 差し込まない構成（テストなど）でも送信は成立します。
func TestNoRecorderIsNotACrash(t *testing.T) {
	d := NewDispatcher("https://example.test")
	d.register("n", 5, &fakeSender{typeID: ChannelEmail})

	if r := d.Notify(context.Background(), &AlertNotification{
		AlertID: "a4", Title: "t", Severity: 9,
	}); r.Sent != 1 {
		t.Errorf("Sent = %d, want 1", r.Sent)
	}
}
