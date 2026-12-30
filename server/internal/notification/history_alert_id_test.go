package notification

import (
	"context"
	"strings"
	"testing"
)

// **通知をアラートに突き合わせられないと、「通知されなかったアラートは
// どれか」に答えられません。**
//
// 実測 (2026-09-29, 検証EC2) で日次の点検はこう出していました:
//
//	下限以上のアラート(24h): 257   通知(24h): 254
//
// 差の 3 件を特定する手段が無く、しかも件数の比較は
// **「3 件落ちた」と「3 件落ちて 3 件重複した」を区別しません**
// （CSPM webhook で踏んだのと同じ形です）。
//
// `Notify` は `*AlertNotification` を受け取っており、AlertID は最初から
// 手元にありました。**持っているのに捨てていた**だけです。

type capturingRecorder struct{ got []HistoryEntry }

func (r *capturingRecorder) Record(_ context.Context, e HistoryEntry) error {
	r.got = append(r.got, e)
	return nil
}

// 送信の結末に、元のアラートの ID が必ず乗ること。
func TestHistoryEntryCarriesTheAlertID(t *testing.T) {
	rec := &capturingRecorder{}
	d := NewDispatcher("http://localhost:3000").WithHistory(rec)
	d.LoadChannels([]ChannelConfig{{
		ID:          "11111111-1111-1111-1111-111111111111",
		Name:        "テスト",
		Type:        "webhook",
		Enabled:     true,
		MinSeverity: 1,
		Config:      map[string]string{"url": "http://127.0.0.1:1/never"},
	}})

	const wantID = "22222222-2222-2222-2222-222222222222"
	d.Notify(context.Background(), &AlertNotification{
		AlertID:  wantID,
		Title:    "タイトル",
		Severity: 9,
		Summary:  "概要",
	})

	if len(rec.got) == 0 {
		t.Fatal("結末が 1 件も記録されていません。**この検査は " +
			"AlertID を見る前に、記録そのものが走っていることを要求します** " +
			"—— 走らなければ下の照合は空振りで緑になります")
	}
	for i, e := range rec.got {
		if e.AlertID != wantID {
			t.Errorf("記録 %d の AlertID = %q, 期待 %q。**これが空だと "+
				"「通知されなかったアラートはどれか」に答えられません** "+
				"—— 件数の比較では落ちた分と重複した分が打ち消し合います",
				i, e.AlertID, wantID)
		}
	}
}

// 送信が失敗した回も ID が乗ること。**失敗こそ引きたい側です。**
func TestFailedSendAlsoCarriesTheAlertID(t *testing.T) {
	rec := &capturingRecorder{}
	d := NewDispatcher("http://localhost:3000").WithHistory(rec)
	d.LoadChannels([]ChannelConfig{{
		ID:          "33333333-3333-3333-3333-333333333333",
		Name:        "届かない",
		Type:        "webhook",
		Enabled:     true,
		MinSeverity: 1,
		// 届かない宛先。status=failed の経路を通します。
		Config: map[string]string{"url": "http://127.0.0.1:1/never"},
	}})

	const wantID = "44444444-4444-4444-4444-444444444444"
	d.Notify(context.Background(), &AlertNotification{
		AlertID: wantID, Title: "t", Severity: 9, Summary: "s",
	})

	var sawFailed bool
	for _, e := range rec.got {
		if e.Status == HistoryFailed {
			sawFailed = true
			if e.AlertID != wantID {
				t.Errorf("失敗の記録に AlertID がありません (%q)。"+
					"**届かなかったアラートを特定できません**", e.AlertID)
			}
		}
	}
	if !sawFailed {
		t.Skip("この環境では failed の経路に入りませんでした（宛先が即座に拒否されない）")
	}
}

// 書く側と読む側で列がずれていないこと。**ずれると `Scan` が全行で失敗し、
// 以前は「履歴 0 件」を返して成功していました。**
func TestInsertAndListAgreeOnColumns(t *testing.T) {
	src := readStoreSource(t)
	ins := between(src, "INSERT INTO notification_history", "VALUES")
	sel := between(src, "SELECT id::text", "FROM notification_history")
	for _, col := range []string{"alert_id"} {
		if !strings.Contains(ins, col) {
			t.Errorf("INSERT に %s がありません。**書かなければ、列があっても永久に NULL です**", col)
		}
		if !strings.Contains(sel, col) {
			t.Errorf("SELECT に %s がありません。**書いても読めなければ画面は空のままです** "+
				"—— この repo で繰り返している「読めないのに 0 件」です", col)
		}
	}
}

// 送信の結末に、送り先チャンネルのテナントが乗ること。**一覧はこれで絞る**ので、
// 空なら記録は 23502 で落ち、別テナントなら他社の画面に出ます。
func TestHistoryEntryCarriesTheChannelsTenant(t *testing.T) {
	const tenant = "AAAAAAAA-0000-0000-0000-00000000000A"
	for _, tc := range []struct {
		name, channelTenant, alertTenant, want string
	}{
		{"テナントのチャンネル", tenant, tenant, strings.ToLower(tenant)},
		// migration 497 以前のチャンネル（テナント空）は既定テナントのもの。
		{"テナントの無いチャンネル", "", "", DefaultTenantID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &capturingRecorder{}
			d := NewDispatcher("http://localhost:3000").WithHistory(rec)
			d.LoadChannels([]ChannelConfig{{
				ID: "55555555-5555-5555-5555-555555555555", Name: "c", Type: "webhook",
				Enabled: true, MinSeverity: 1, TenantID: tc.channelTenant,
				Config: map[string]string{"url": "http://127.0.0.1:1/never"},
			}})
			d.Notify(context.Background(), &AlertNotification{
				AlertID: "66666666-6666-6666-6666-666666666666", Title: "t", Severity: 9,
				TenantID: tc.alertTenant,
			})
			if len(rec.got) == 0 {
				t.Fatal("結末が 1 件も記録されていません（下の照合が空振りで緑になります）")
			}
			for i, e := range rec.got {
				if e.TenantID != tc.want {
					t.Errorf("記録 %d の TenantID = %q, 期待 %q", i, e.TenantID, tc.want)
				}
			}
		})
	}
}
