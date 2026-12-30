package detection

import (
	"sort"
	"time"

	"github.com/edr-platform/server/internal/dedup"
)

// NotifyReplaySend は notification_history の 1 行（送信 1 件）。
//
// 間引きの効果を見積もるために、**本番の notifyGate をそのまま通して**
// 過去の送信を再生します。SQL で群の切り方を書き直すと、式が少しずれた
// だけで「減るはず」の数字が別物になります（cmd/notify-replay）。
type NotifyReplaySend struct {
	Channel string
	SentAt  time.Time
	// 以下はアラートの列。AlertID が空なら、アラート起因でない送信
	// （テスト送信・CSPM など）で、間引きの対象外としてそのまま数える。
	AlertID   string
	AgentID   string
	Hostname  string
	Title     string
	Source    string
	MITRETech string
	Severity  int
	EventIDs  []string
	CreatedAt time.Time
	// Merged は dedup がこのアラートを別のアラートに統合した（merged_into）。
	Merged bool
	// LinkedBy は送信とアラートをどう結び付けたか（"alert_id" / "title_time"）。
	// 再生には使わず、見積もりの確かさとして報告する。
	LinkedBy string
}

// NotifyReplayDay は 1 日 × 1 チャンネルの送信数。日は UTC。
type NotifyReplayDay struct {
	Day     string `json:"day"`
	Channel string `json:"channel"`
	// Before は実際に送った数。
	Before int `json:"before"`
	// DedupMerged は Before のうち、dedup が後で統合したアラートの送信。
	// **重複排除そのものの判断**で、間引きの式とは独立に数えた重複です。
	DedupMerged int `json:"dedup_merged"`
	// Kept は間引いても送る数（群の初回と、高い重大度の後続）。
	Kept int `json:"kept"`
	// Summaries は代わりに送る続報の数。
	Summaries int `json:"summaries"`
}

// After は間引いたあとに届く数。
func (d NotifyReplayDay) After() int { return d.Kept + d.Summaries }

// ReplayNotifyGate は送信履歴を notifyGate に通し、日×チャンネルの
// 送信数を「実際」と「間引いた場合」で並べる。
//
// warmupBefore より前の送信は、群の状態を作るためだけに通して数えない。
// 窓の始まりで、直前に送った初回の後続が「初回」に数えられるのを防ぐため
// （渡すのは窓の始まりから dedup.TitleWindow 前まで）。
//
// 仮定:
//   - 続報は notifySummaryInterval ごとに、最初の送信から刻んだ時刻に出る。
//     本番のティッカーはプロセスの起動から刻むので、時刻は数分ずれうる。
//   - 続報は、畳んだ後続が実際に送られていたチャンネルにだけ届く。
//   - 再生は 1 プロセスとして通す。レプリカが分かれていた分、本番の方が多い。
func ReplayNotifyGate(sends []NotifyReplaySend, warmupBefore time.Time) []NotifyReplayDay {
	return ReplayNotifyGateWith(sends, warmupBefore, false)
}

// ReplayNotifyGateWith は続報の時機を選んで再生する。summaryAtClose が true
// なら、続報は群の窓が閉じたときに 1 通だけ出る（notifyGate.summaryAtClose）。
func ReplayNotifyGateWith(sends []NotifyReplaySend, warmupBefore time.Time, summaryAtClose bool) []NotifyReplayDay {
	sorted := make([]NotifyReplaySend, len(sends))
	copy(sorted, sends)
	at := func(s NotifyReplaySend) time.Time {
		if s.AlertID != "" && !s.CreatedAt.IsZero() {
			return s.CreatedAt
		}
		return s.SentAt
	}
	sort.SliceStable(sorted, func(i, j int) bool {
		if !at(sorted[i]).Equal(at(sorted[j])) {
			return at(sorted[i]).Before(at(sorted[j]))
		}
		return sorted[i].AlertID < sorted[j].AlertID
	})

	var clock time.Time
	gate := newNotifyGate(func() time.Time { return clock })
	gate.summaryAtClose = summaryAtClose

	days := map[[2]string]*NotifyReplayDay{}
	day := func(t time.Time, ch string) *NotifyReplayDay {
		k := [2]string{t.UTC().Format("2006-01-02"), ch}
		d, ok := days[k]
		if !ok {
			d = &NotifyReplayDay{Day: k[0], Channel: ch}
			days[k] = d
		}
		return d
	}

	// 1 件のアラートは、チャンネルの数だけ行がある。判断はアラートごとに 1 回。
	decided := map[string]bool{}
	// 畳んだアラート → 入った群、群 → 後続が実際に届いていたチャンネル。
	groupOf := map[string]*notifyGroup{}
	foldedTo := map[*notifyGroup]map[string]struct{}{}

	var nextFlush time.Time
	flush := func(until time.Time) {
		for !nextFlush.IsZero() && !until.Before(nextFlush) {
			clock = nextFlush
			for _, f := range gate.drain() {
				if clock.Before(warmupBefore) {
					delete(foldedTo, f.group)
					continue
				}
				for ch := range foldedTo[f.group] {
					day(clock, ch).Summaries++
				}
				delete(foldedTo, f.group)
			}
			nextFlush = nextFlush.Add(notifySummaryInterval)
		}
	}

	for _, s := range sorted {
		t := at(s)
		if nextFlush.IsZero() {
			nextFlush = t.Add(notifySummaryInterval)
		}
		flush(t)
		clock = t
		counted := !t.Before(warmupBefore)

		if s.AlertID == "" {
			if counted {
				d := day(t, s.Channel)
				d.Before++
				d.Kept++
			}
			continue
		}

		send, seen := decided[s.AlertID]
		if !seen {
			var grp *notifyGroup
			send, grp = gate.admitGroup(s.AlertID, insertAlertParams{
				AgentID: s.AgentID, Hostname: s.Hostname, Title: s.Title, Source: s.Source,
				MITRETech: s.MITRETech, Severity: s.Severity, EventIDs: s.EventIDs,
			})
			decided[s.AlertID] = send
			if !send {
				groupOf[s.AlertID] = grp
			}
		}
		if grp := groupOf[s.AlertID]; grp != nil {
			if foldedTo[grp] == nil {
				foldedTo[grp] = map[string]struct{}{}
			}
			foldedTo[grp][s.Channel] = struct{}{}
		}
		if counted {
			d := day(t, s.Channel)
			d.Before++
			if s.Merged {
				d.DedupMerged++
			}
			if send {
				d.Kept++
			}
		}
	}
	// 最後の送信の群が閉じきるまで回す（窓の終わりで閉じる方式では、
	// 続報は最後の送信から最長 dedup.TitleWindow 後に出る）。
	if !nextFlush.IsZero() {
		var last time.Time
		for _, s := range sorted {
			if t := at(s); t.After(last) {
				last = t
			}
		}
		flush(last.Add(dedup.TitleWindow + notifySummaryInterval))
	}

	out := make([]NotifyReplayDay, 0, len(days))
	for _, d := range days {
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Day != out[j].Day {
			return out[i].Day < out[j].Day
		}
		return out[i].Channel < out[j].Channel
	})
	return out
}
