package scheduler

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/edr-platform/server/internal/notification"
	"github.com/edr-platform/server/internal/safego"
	"github.com/edr-platform/server/internal/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

// HeartbeatMonitor checks for agents that haven't sent a heartbeat recently
// and creates alerts for them.
//
// **ハートビート監視はこれ 1 本です**（台帳 P4-21、2026-12-16 に統合）。
// 以前は detection にも同じ役の監視（internal/detection/heartbeat_monitor.go）が
// あり、同じ題名のアラートを作るのに status は書き換えませんでした。2 本が
// 題名の一致だけで重複を避けていたので、detection が先に鳴らすと、こちらが
// 端末を offline にせず、落ちた端末が online のまま残りました（2026-12-11、
// ENDPOINT-01 で実測。#2438 で塞いだ）。片方の題名を変えれば同じ穴が戻る形だったので、
// detection 側を外し、閾値の環境変数（HEARTBEAT_TIMEOUT_MINUTES /
// HEARTBEAT_INTERVAL_MINUTES）はこちらで読みます。
//
// 退役した端末（agentstatus.Retired）は対象に入りません —— 探すのは
// status='online' の行だけで、見つけた端末は offline にするので、1 回の離脱に
// つき 1 件です。detection 側は status を変えなかったので、除外の語彙から
// 'deleted' が漏れたときに 10 分ごとに 1 件を作り続けました（2026-09-29、30 日で
// 1,354 件）。
type HeartbeatMonitor struct {
	pool             *pgxpool.Pool
	checkInterval    time.Duration
	offlineThreshold time.Duration
	// notifier は nil でよい（通知しないだけ）。**ただし既定で nil には
	// しません** —— 端末が落ちたことが誰にも伝わらない状態が、この項目を
	// 足した理由そのものです。
	//
	// 型は同じ package の `Notifier`（cspm_notify.go）を使い回します。
	// **同じものを 2 つ宣言しません** —— 片方だけが変わると、どちらが
	// 本物か分からなくなります。
	notifier Notifier
}

func NewHeartbeatMonitor(pool *pgxpool.Pool) *HeartbeatMonitor {
	return &HeartbeatMonitor{
		pool:             pool,
		checkInterval:    2 * time.Minute,
		offlineThreshold: 5 * time.Minute,
	}
}

// WithTimings はオフラインと判定するまでの分数と、見回りの間隔（分）を変える。
// 1 未満は既定（5 分・2 分）のまま。cmd/api が HEARTBEAT_TIMEOUT_MINUTES /
// HEARTBEAT_INTERVAL_MINUTES から渡す（以前は detection 側の監視だけが読んでいた）。
func (m *HeartbeatMonitor) WithTimings(timeoutMin, intervalMin int) *HeartbeatMonitor {
	if timeoutMin >= 1 {
		m.offlineThreshold = time.Duration(timeoutMin) * time.Minute
	}
	if intervalMin >= 1 {
		m.checkInterval = time.Duration(intervalMin) * time.Minute
	}
	return m
}

// WithNotifier は送信先を差し込む。
func (m *HeartbeatMonitor) WithNotifier(n Notifier) *HeartbeatMonitor {
	m.notifier = n
	return m
}

// Run starts the heartbeat monitor loop.
func (m *HeartbeatMonitor) Run(ctx context.Context) {
	ticker := time.NewTicker(m.checkInterval)
	defer ticker.Stop()
	slog.Info("ハートビートモニター起動", "threshold", m.offlineThreshold)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			trackRun(ctx, "heartbeat_monitor", m.check)
		}
	}
}

func (m *HeartbeatMonitor) check(ctx context.Context) {
	// Find agents that are still marked online but haven't reported recently.
	//
	// **status の書き換えは常に行い、アラートだけ重複を避けます**（台帳 P4-21、
	// 2026-12-11）。以前は「直近 10 分にオフラインのアラートがある端末」を探す
	// 対象そのものから外していたので、別の書き手が先に鳴らすと status が online の
	// まま残りました（型の説明を参照）。
	//
	// 重複の判定は**出自（source='heartbeat'）で**見ます。題名の一致で見ると、
	// 題名を変えたときに黙って外れます。10 分の窓は、online に戻ってすぐまた
	// 落ちる端末（瞬断を繰り返す端末）で通知を重ねないためのものです。
	//
	// **1 回の見回りで、対象を全部拾い切ります**（id 順に heartbeatBatch 件ずつ）。
	// 以前は LIMIT 20 の 1 回きりで、detection 側の監視（上限なし）が残りを鳴らして
	// いました。統合した今そのままだと、1,000 台が一斉に落ちたとき全部を鳴らし
	// 終えるまで約 100 分かかり、その前に戻った端末には一度も鳴りません（#2519 の
	// Codex の指摘）。続きは「直前の id より後」で取るので、offline への書き換えが
	// 失敗した端末があっても同じ行を拾い直し続けることはありません。
	threshold := fmt.Sprintf("%.0f seconds", m.offlineThreshold.Seconds())
	after := ""
	for {
		rows, err := m.pool.Query(ctx,
			`SELECT a.id::text, a.hostname,
			        COALESCE(array_to_string(a.ip_addresses, ', '), ''),
			        EXISTS (
			            SELECT 1 FROM alerts al
			            WHERE al.agent_id = a.id
			              AND al.source = 'heartbeat'
			              AND al.created_at > NOW() - INTERVAL '10 minutes'
			        ) AS recently_alerted
			 FROM agents a
			 WHERE a.status = 'online'
			   AND a.last_seen < NOW() - $1::INTERVAL
			   AND a.id::text > $2
			 ORDER BY a.id::text
			 LIMIT $3`,
			threshold, after, heartbeatBatch,
		)
		if err != nil {
			fail(ctx, err, "ハートビートチェック失敗")
			return
		}
		n := 0
		for rows.Next() {
			var id, hostname, ip string
			var recentlyAlerted bool
			if err := rows.Scan(&id, &hostname, &ip, &recentlyAlerted); err != nil {
				continue
			}
			n++
			after = id
			if !recentlyAlerted {
				m.createOfflineAlert(ctx, id, hostname, ip)
			}
			m.markAgentOffline(ctx, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			fail(ctx, err, "ハートビート切れエージェントの走査が途中で終わりました。オフライン通知が出ないエージェントがあります")
			return
		}
		if n < heartbeatBatch || ctx.Err() != nil {
			return
		}
	}
}

// heartbeatBatch は 1 回の問い合わせで拾う端末の数。見回りは全部を拾い切るまで続ける。
var heartbeatBatch = 20

func (m *HeartbeatMonitor) createOfflineAlert(ctx context.Context, agentID, hostname, ip string) {
	title := fmt.Sprintf("エージェントオフライン: %s", hostname)
	desc := fmt.Sprintf("エージェント %s (%s) が %s 以上ハートビートを送信していません。",
		hostname, ip, m.offlineThreshold)

	// **id を受け取ります。** 通知に載せると、後から
	// `notification_history.alert_id` で「この端末のオフラインは誰に
	// 届いたか」を引けます。
	var alertID string
	err := m.pool.QueryRow(ctx,
		`INSERT INTO alerts (rule_key, agent_id, title, description, severity, status, source, tenant_id)
		 VALUES ('detector:heartbeat_scheduler', $1::uuid, $2, $3, 8, 'open', 'heartbeat', `+store.AlertTenantFromAgentSQL("$1::uuid")+`)
		 RETURNING id::text`,
		agentID, title, desc,
	).Scan(&alertID)
	if err != nil {
		fail(ctx, err, "オフラインアラートの作成に失敗しました", "agent_id", agentID)
		return
	}
	slog.Info("エージェントオフラインアラート作成", "agent_id", agentID, "hostname", hostname)

	// **端末が落ちたことを、誰にも伝えていませんでした。**
	//
	// 実測 (2026-09-29, 検証EC2): 出自 heartbeat の severity 8 は 30 日で
	// 7 件。**通知は全期間で 0 件**でした。チャンネルの下限は 8 なので、
	// 繋げば届きます。30 日で 7 件なので、量も問題になりません。
	//
	// ここは `status = 'online'` の端末が落ちた瞬間にだけ通り、直後に
	// `markAgentOffline` が status を変えるので、**1 回の離脱につき 1 件**
	// です（繰り返さないことは実測の 7 件が示しています）。
	m.notifyOffline(alertID, title, desc, hostname)
}

func (m *HeartbeatMonitor) markAgentOffline(ctx context.Context, agentID string) {
	// **書けないと、落ちている端末が画面では「オンライン」のままです。**
	if _, err := m.pool.Exec(ctx,
		`UPDATE agents SET status='offline', updated_at=NOW() WHERE id=$1`, agentID); err != nil {
		fail(ctx, err, "エージェントをオフラインにできませんでした", "agent_id", agentID)
	}
}

// notifyOffline は 1 件送ります。
//
// **別の goroutine・別の context で送ります。** 呼び出し元の ctx は tick が
// 戻ると取り消されるので、そのまま渡すと SMTP / HTTP を送信の途中で切ります
// （`alert_pipeline_notify.go` が同じ理由で `context.Background()` を
// 使っています）。
//
// 送信に失敗してもアラートは巻き戻しません。**送れなかったことと、
// 検知しなかったことは別です。**
func (m *HeartbeatMonitor) notifyOffline(alertID, title, desc, hostname string) {
	if m.notifier == nil {
		return
	}
	n := &notification.AlertNotification{
		AlertID:   alertID,
		Title:     title,
		Severity:  8,
		Status:    "open",
		Hostname:  hostname,
		RuleName:  "ハートビート監視",
		Summary:   desc,
		CreatedAt: time.Now(),
	}
	safego.Go("scheduler.HeartbeatMonitor.notifyOffline", func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		// 送信先が 1 つも無いのは「チャンネル未設定」と「読み出しに失敗して
		// 空一覧になった」の両方で起きます。どちらも黙って 0 件になるので、
		// 数だけでも残しておかないと後から区別できません。
		if r := m.notifier.Notify(ctx, n); r.Eligible == 0 {
			slog.Debug("ハートビート監視: 対象の通知チャンネルがありません",
				"alert", alertID, "hostname", hostname)
		}
	})
}
