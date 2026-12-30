package notification

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// `Eligible == 0` には理由が 3 つあり、**運用者のすべきことが全部違います。**
//
//	送り先が無い       チャンネルを作る                 設定漏れ
//	全部が遮断中       チャンネルの設定を直す           障害
//	重大度の下限未満   何もしなくてよい                 意図どおり
//
// 3 つ目を設定漏れとして扱っていたため、**意図どおりの動作が 5 分おきに
// ERROR として記録され続けていました**（実測 2026-09-08: 検証環境の通知
// 失敗ログは 6 時間ぶんが全部これで、本物の障害はそこに埋もれる）。
//
// 3 つとも同じ `Eligible == 0` から出るので、**取り違えるとログの意味が
// 反転します。** 将来 1 つにまとめられても気づけるよう、ここで分けて固定します。
func TestEligibleZeroDistinguishesItsThreeReasons(t *testing.T) {
	slack := func(id string, enabled bool, floor int) ChannelConfig {
		return ChannelConfig{
			ID:          id,
			Name:        id,
			Type:        ChannelSlack,
			Config:      map[string]string{"webhook_url": "https://hooks.slack.com/test"},
			Enabled:     enabled,
			MinSeverity: floor,
		}
	}

	t.Run("送り先が無い", func(t *testing.T) {
		d := NewDispatcher("http://x")
		d.LoadChannels([]ChannelConfig{slack("off", false, 1)})

		err := d.NotifyText(context.Background(), "msg", 9)
		if err == nil {
			t.Fatal("チャンネルが 1 つも無いのに成功しました")
		}
		if errors.Is(err, ErrBelowSeverityFloor) {
			t.Errorf("設定漏れを「重大度の下限未満」と取り違えています: %v", err)
		}
		if !strings.Contains(err.Error(), "送信先がありません") {
			t.Errorf("設定漏れとして報告されていません: %v", err)
		}
	})

	t.Run("重大度の下限に届かない", func(t *testing.T) {
		d := NewDispatcher("http://x")
		d.LoadChannels([]ChannelConfig{slack("high", true, 8)})

		err := d.NotifyText(context.Background(), "msg", 6)
		if err == nil {
			t.Fatal("送っていないのに成功を返しました")
		}
		if !errors.Is(err, ErrBelowSeverityFloor) {
			t.Errorf("**意図どおりの動作が失敗として報告されています。** "+
				"ErrBelowSeverityFloor で包んでください: %v", err)
		}
	})

	t.Run("下限に届けば送る対象になる", func(t *testing.T) {
		d := NewDispatcher("http://x")
		d.LoadChannels([]ChannelConfig{slack("high", true, 8)})

		r := d.Notify(context.Background(), &AlertNotification{
			AlertID: "a", Title: "t", Severity: 9, CreatedAt: time.Now(),
		})
		if r.Eligible != 1 {
			t.Errorf("Eligible=%d。下限を満たすチャンネルが対象になっていません", r.Eligible)
		}
		if r.BelowFloor != 0 {
			t.Errorf("BelowFloor=%d。下限を満たしているのに数えられています", r.BelowFloor)
		}
	})
}

// BelowFloor が実際に数えられていること。
//
// **数えていないと ErrBelowSeverityFloor に分岐できません** —— 分岐条件が
// `BelowFloor > 0` なので、ここが 0 のままだと設定漏れ側に落ちます。
func TestBelowFloorCountsEnabledChannelsUnderTheFloor(t *testing.T) {
	d := NewDispatcher("http://x")
	d.LoadChannels([]ChannelConfig{
		{ID: "a", Name: "a", Type: ChannelSlack, Enabled: true, MinSeverity: 8,
			Config: map[string]string{"webhook_url": "https://hooks.slack.com/test"}},
		{ID: "b", Name: "b", Type: ChannelSlack, Enabled: true, MinSeverity: 9,
			Config: map[string]string{"webhook_url": "https://hooks.slack.com/test"}},
		// 無効なものは数えない。**「無効」と「下限未満」は別の理由**で、
		// 混ぜると「チャンネルはあるのに届かない」と読めてしまう。
		{ID: "c", Name: "c", Type: ChannelSlack, Enabled: false, MinSeverity: 1,
			Config: map[string]string{"webhook_url": "https://hooks.slack.com/test"}},
	})

	r := d.Notify(context.Background(), &AlertNotification{
		AlertID: "a", Title: "t", Severity: 5, CreatedAt: time.Now(),
	})
	if r.BelowFloor != 2 {
		t.Errorf("BelowFloor=%d, want 2（有効かつ下限未満のものだけ）", r.BelowFloor)
	}
	if r.Eligible != 0 {
		t.Errorf("Eligible=%d, want 0", r.Eligible)
	}
}
