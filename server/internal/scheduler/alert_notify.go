package scheduler

// 自前で `INSERT INTO alerts` を撃つスケジューラの、通知チャンネルへの後段（台帳 P4-18）。
//
// `AlertPipeline` を通るアラートは `notifyAlertCreated` で通知されるが、
// スケジューラ系は自分で書くので、後段を自分で付けないと誰にも届かない。
// 送り方は heartbeat・脆弱性スキャンと同じ:
//
//	別 goroutine・別 context（呼び手の ctx が切れても送り切る）
//	送れなくてもアラートは巻き戻さない（行はもう在る。通知は付け足し）
//	送るかどうかはチャンネルの最小深刻度が決める（ここでは絞らない）

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"time"

	"github.com/edr-platform/server/internal/notification"
	"github.com/edr-platform/server/internal/safego"
)

// notifyTimeout は 1 通の送信に使う時間。heartbeat・脆弱性スキャンと揃える。
const notifyTimeout = 30 * time.Second

// sendAlertNotification は作ったアラート 1 件を通知チャンネルへ送る。
// notifier が nil なら何もしない（通知先を渡されていない構成）。
func sendAlertNotification(notifier Notifier, from string, n *notification.AlertNotification) {
	if notifier == nil || n == nil {
		return
	}
	if n.CreatedAt.IsZero() {
		n.CreatedAt = time.Now()
	}
	if n.Status == "" {
		n.Status = "open"
	}
	safego.Go("scheduler."+from+".notify", func() {
		ctx, cancel := context.WithTimeout(context.Background(), notifyTimeout)
		defer cancel()
		// 0 件は「チャンネル未設定」「最小深刻度に届かない」「読み出し失敗」の
		// どれでも起きる。黙って 0 にならないよう数だけ残す。
		if r := notifier.Notify(ctx, n); r.Eligible == 0 {
			slog.Debug("通知: 対象の通知チャンネルがありません（最小深刻度に届かないか未設定）",
				"from", from, "alert", n.AlertID, "severity", n.Severity)
		}
	})
}

// retroNotifyPerPass は、遡及の走査 1 回で個別に送る通知の上限。
//
// **遡及の走査は 1 回で大量に当たりうる。** 新しい IOC の一括取り込みや、
// 新しいルール 1 本が過去 24 時間の process イベント全体に当たると、1 回で
// 数百件のアラートになる（retro_ioc は 2026-07 の 1 週間で 526 件を作った。
// retro_rule は 1 回 200 件まで）。そのまま送ると、その数だけ Slack が鳴る。
//
// だから走査の間は溜めて、終わりに深刻度の高い順に上位だけを個別に送り、
// 残りは件数と最大深刻度を 1 通にまとめる（notify_gate の「群の 2 件目以降は
// 続報に畳む」と同じ考え方）。
const retroNotifyPerPass = 3

// alertNotifyBatch は 1 回の走査で作ったアラートの通知を溜めて、終わりに送る。
// 同じ走査の goroutine からだけ触る前提（ロックは持たない）。
//
// **テナントごとに数える。** Dispatcher は通知をアラートと同じテナントの
// チャンネルにだけ送る（migration 497）。まとめの 1 通に複数テナントの件数を
// 混ぜると、あるテナントのチャンネルに他社の件数が載る。だから上位もまとめも
// テナント単位で作り、まとめには TenantID を明示する（AlertID が無いので
// Dispatcher は引けない）。
type alertNotifyBatch struct {
	notifier Notifier
	from     string // ログと safego の名前
	label    string // まとめの通知に出す名前（例: 遡及IOC照合）
	limit    int

	groups map[string]*alertNotifyGroup
	order  []string // テナントを最初に見た順（送る順を決まったものにする）
}

type alertNotifyGroup struct {
	top []*notification.AlertNotification // 深刻度の高い順に最大 limit 件
	// 個別に送らない分。件数と最大深刻度だけ持つ（中身は画面で見てもらう）。
	restCount  int
	restMaxSev int
}

func newAlertNotifyBatch(notifier Notifier, from, label string, limit int) *alertNotifyBatch {
	if limit < 1 {
		limit = 1
	}
	return &alertNotifyBatch{notifier: notifier, from: from, label: label, limit: limit,
		groups: map[string]*alertNotifyGroup{}}
}

// add は 1 件を溜める。notifier が無ければ何もしない。n.TenantID で数え分ける。
func (b *alertNotifyBatch) add(n *notification.AlertNotification) {
	if b == nil || b.notifier == nil || n == nil {
		return
	}
	g := b.groups[n.TenantID]
	if g == nil {
		g = &alertNotifyGroup{}
		b.groups[n.TenantID] = g
		b.order = append(b.order, n.TenantID)
	}
	g.top = append(g.top, n)
	// 深刻度の高い順（同じなら先に作った順）。安定ソートなので先着が残る。
	sort.SliceStable(g.top, func(i, j int) bool { return g.top[i].Severity > g.top[j].Severity })
	if len(g.top) > b.limit {
		dropped := g.top[len(g.top)-1]
		g.top = g.top[:len(g.top)-1]
		g.restCount++
		if dropped.Severity > g.restMaxSev {
			g.restMaxSev = dropped.Severity
		}
	}
}

// flush は溜めた分を送る。テナントごとに、上位は個別に、残りは 1 通にまとめる。
// 走査が途中で打ち切られても、作った行の分は送る（行はもう在る）。
func (b *alertNotifyBatch) flush() {
	if b == nil || b.notifier == nil {
		return
	}
	for _, tenant := range b.order {
		g := b.groups[tenant]
		for _, n := range g.top {
			sendAlertNotification(b.notifier, b.from, n)
		}
		if g.restCount > 0 {
			sendAlertNotification(b.notifier, b.from, &notification.AlertNotification{
				Title:    fmt.Sprintf("%s: ほかに %d 件のアラートを作成しました", b.label, g.restCount),
				Severity: g.restMaxSev,
				RuleName: b.label,
				TenantID: tenant,
				Summary: fmt.Sprintf("同じ走査で %d 件を個別に通知し、残り %d 件（最大深刻度 %d）は"+
					"この 1 通にまとめました。一覧はアラート画面で確認してください。",
					len(g.top), g.restCount, g.restMaxSev),
			})
		}
	}
	b.groups, b.order = map[string]*alertNotifyGroup{}, nil
}
