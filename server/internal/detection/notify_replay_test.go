package detection

import (
	"testing"
	"time"
)

// incidentSends は 2026-10-01 03:53:21〜03:55:23Z の notification_history と同じ形:
// 再起動 4 回 × 組み込み / "(DB)" の 2 本が「SOCチーム Slack」に 8 通。
// dedup は 8 件のうち 7 件を最初の 1 件に統合した（merged_into）。
func incidentSends() []NotifyReplaySend {
	base := time.Date(2026, 10, 1, 3, 53, 21, 0, time.UTC)
	var out []NotifyReplaySend
	for i, ev := range []string{"ev-1", "ev-2", "ev-3", "ev-4"} {
		at := base.Add(time.Duration(i) * 40 * time.Second)
		for _, db := range []bool{false, true} {
			p := tamperParams(db, ev)
			id := "b-" + ev
			if db {
				id = "d-" + ev
			}
			out = append(out, NotifyReplaySend{
				Channel: "SOCチーム Slack", SentAt: at.Add(time.Second),
				AlertID: id, AgentID: p.AgentID, Title: p.Title, Source: p.Source,
				MITRETech: p.MITRETech, Severity: p.Severity, EventIDs: p.EventIDs,
				CreatedAt: at, Merged: id != "b-ev-1",
			})
		}
	}
	return out
}

// **実測の 8 通が、再生では 1 通 + 続報 1 通になること。**
func TestReplayOfTheRestartBurst(t *testing.T) {
	got := ReplayNotifyGate(incidentSends(), time.Time{})
	if len(got) != 1 {
		t.Fatalf("日×チャンネルが %d 行: %+v", len(got), got)
	}
	d := got[0]
	if d.Day != "2026-10-01" || d.Channel != "SOCチーム Slack" {
		t.Errorf("行 = %+v", d)
	}
	if d.Before != 8 || d.DedupMerged != 7 {
		t.Errorf("実際 = %d（dedup 統合 %d）、want 8（7）", d.Before, d.DedupMerged)
	}
	if d.Kept != 1 || d.Summaries != 1 || d.After() != 2 {
		t.Errorf("間引き後 = 初回 %d + 続報 %d、want 1 + 1", d.Kept, d.Summaries)
	}
}

// **アラート起因でない送信は、そのまま数えること。**
func TestReplayPassesNonAlertSendsThrough(t *testing.T) {
	sends := []NotifyReplaySend{
		{Channel: "c", SentAt: time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)},
		{Channel: "c", SentAt: time.Date(2026, 10, 1, 0, 0, 1, 0, time.UTC)},
	}
	got := ReplayNotifyGate(sends, time.Time{})
	if len(got) != 1 || got[0].Before != 2 || got[0].Kept != 2 {
		t.Errorf("アラート起因でない送信を間引いています: %+v", got)
	}
}

// **窓の始まりより前の送信は数えないが、群は作ること。**
//
// 数えない分を捨ててしまうと、窓の直前に送った初回の後続が「初回」に
// 数えられ、間引きの効果が小さく出ます。
func TestReplayWarmupBuildsGroupsWithoutCounting(t *testing.T) {
	sends := incidentSends()
	from := sends[2].CreatedAt // 2 回目の再起動から数える
	got := ReplayNotifyGate(sends, from)
	if len(got) != 1 {
		t.Fatalf("行 = %+v", got)
	}
	if got[0].Before != 6 {
		t.Errorf("窓の中の送信 = %d、want 6", got[0].Before)
	}
	if got[0].Kept != 0 {
		t.Errorf("窓の前に送った初回の後続を、初回として %d 件数えています", got[0].Kept)
	}
	if got[0].Summaries != 1 {
		t.Errorf("続報 = %d、want 1", got[0].Summaries)
	}
}

// **続報は、後続が実際に届いていたチャンネルにだけ数えること。**
func TestReplaySummaryGoesToTheChannelsThatGotTheFollowers(t *testing.T) {
	sends := incidentSends()
	// 初回だけ別チャンネルにも届いていた（後続は届いていない）。
	extra := sends[0]
	extra.Channel = "メール"
	sends = append(sends, extra)

	got := ReplayNotifyGate(sends, time.Time{})
	for _, d := range got {
		switch d.Channel {
		case "メール":
			if d.Kept != 1 || d.Summaries != 0 {
				t.Errorf("メール = %+v（初回 1、続報 0）", d)
			}
		case "SOCチーム Slack":
			if d.Summaries != 1 {
				t.Errorf("Slack の続報 = %d", d.Summaries)
			}
		}
	}
}

// **窓の始まりより前に出た続報も数えないこと。**
func TestReplayDoesNotCountSummariesBeforeTheWindow(t *testing.T) {
	sends := incidentSends()[:2] // 初回と "(DB)" の双子
	from := sends[0].CreatedAt.Add(notifySummaryInterval + time.Minute)
	if got := ReplayNotifyGate(sends, from); len(got) != 0 {
		t.Errorf("窓の前の続報を数えています: %+v", got)
	}
}

// sparseRepeats は、同じ端末で同じアラートが 15 分おきに 4 回出る形（1 時間の窓に収まる）。
// 実データ（2026-09-28〜10-04）では、繰り返しの大半がこの「まばら」な形で、
// 5 分ごとの続報は畳んだ 1 件を 1 通に置き換えるだけになっていた
// （畳んだ 334 件に対し続報 285 通）。
func sparseRepeats() []NotifyReplaySend {
	base := time.Date(2026, 10, 2, 9, 0, 0, 0, time.UTC)
	var out []NotifyReplaySend
	for i, ev := range []string{"ev-1", "ev-2", "ev-3", "ev-4"} {
		p := tamperParams(false, ev)
		p.MITRETech = ""
		at := base.Add(time.Duration(i) * 15 * time.Minute)
		out = append(out, NotifyReplaySend{
			Channel: "c", SentAt: at, AlertID: "a-" + ev, AgentID: p.AgentID, Title: p.Title,
			Source: p.Source, Severity: p.Severity, EventIDs: p.EventIDs, CreatedAt: at,
		})
	}
	return out
}

// **まばらな繰り返しは、5 分ごとの続報では減らず、窓の終わりの続報なら減ること。**
func TestReplayComparesSummaryTiming(t *testing.T) {
	every5 := ReplayNotifyGateWith(sparseRepeats(), time.Time{}, false)
	atClose := ReplayNotifyGateWith(sparseRepeats(), time.Time{}, true)
	if len(every5) != 1 || len(atClose) != 1 {
		t.Fatalf("行 = %+v / %+v", every5, atClose)
	}
	if every5[0].Kept != 1 || every5[0].Summaries != 3 {
		t.Errorf("5 分ごと = 初回 %d + 続報 %d、want 1 + 3（1 件ずつ置き換わるだけ）",
			every5[0].Kept, every5[0].Summaries)
	}
	if atClose[0].Kept != 1 || atClose[0].Summaries != 1 {
		t.Errorf("窓の終わり = 初回 %d + 続報 %d、want 1 + 1", atClose[0].Kept, atClose[0].Summaries)
	}
}
