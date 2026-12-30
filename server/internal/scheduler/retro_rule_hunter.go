package scheduler

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	detectionrules "github.com/edr-platform/server/internal/detection/rules"
	"github.com/edr-platform/server/internal/store"
	"github.com/edr-platform/server/internal/tick"
)

// ruleEvaluator is the subset of *detectionrules.RuleEngine the hunter needs.
type ruleEvaluator interface {
	// EvaluateForTenant は共有のルールと tenant のルールだけを当てる（段階 2）。
	// 過去のイベントにも、ほかのテナントのルールは当てない。
	EvaluateForTenant(ctx context.Context, evt interface{}, tenant string) ([]*detectionrules.RuleMatch, error)
}

// RetroRuleHunter re-evaluates recent historical process events against Sigma
// rules that were ENABLED after those events happened. The live engine only sees
// "new events × current rules"; a rule added today never fires on yesterday's
// activity. This covers the other half — "historical events × new rules" — so an
// attack that occurred before its detection rule existed is still caught. It
// advances a watermark over rule-creation time so each new rule is retro-hunted
// exactly once. Idempotent and best-effort (missing tables ⇒ skip silently).
type RetroRuleHunter struct {
	pool      *pgxpool.Pool
	eval      ruleEvaluator
	lookback  time.Duration
	interval  time.Duration
	maxEvents int
	maxAlerts int

	// notifier は通知チャンネル（台帳 P4-18）。nil なら通知しない。
	// batch は走査 1 回分の通知を溜める（alert_notify.go）。hunt が作って送る。
	notifier Notifier
	batch    *alertNotifyBatch
}

// WithNotifier は作ったアラートの通知先を設定する（台帳 P4-18）。
//
// 新しいルール 1 本が過去 24 時間の process イベント全体に当たると、1 回で
// maxAlerts（200）件まで作る。走査ごとにテナントあたり上位 retroNotifyPerPass 件
// ＋まとめ 1 通に間引く。
func (h *RetroRuleHunter) WithNotifier(n Notifier) *RetroRuleHunter {
	h.notifier = n
	return h
}

// NewRetroRuleHunter constructs a hunter. lookbackHours<=0 defaults to 24.
func NewRetroRuleHunter(pool *pgxpool.Pool, eval ruleEvaluator, lookbackHours int, interval time.Duration) *RetroRuleHunter {
	if lookbackHours <= 0 {
		lookbackHours = 24
	}
	if interval <= 0 {
		interval = time.Hour
	}
	return &RetroRuleHunter{
		pool:      pool,
		eval:      eval,
		lookback:  time.Duration(lookbackHours) * time.Hour,
		interval:  interval,
		maxEvents: 5000,
		maxAlerts: 200,
	}
}

// Run hunts once on startup, then every interval, until ctx is cancelled.
func (h *RetroRuleHunter) Run(ctx context.Context) {
	if h.pool == nil || h.eval == nil {
		return
	}
	tick.Exclusive(ctx, h.pool, "retro_rule_hunter", h.interval, h.hunt)
	t := time.NewTicker(h.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			tick.Exclusive(ctx, h.pool, "retro_rule_hunter", h.interval, h.hunt)
		}
	}
}

// ensureState seeds the single watermark row. Migration 443 declares the table
// and seeds the row; this stays because it is the one statement here the
// runtime role is allowed to issue, and it recovers a database that was
// unreachable at boot without disabling the component for the lifetime of the
// process. The CREATE TABLE that used to sit above it is gone — under the
// least-privilege role it could only ever fail, because PostgreSQL checks the
// schema's CREATE privilege before it checks whether the table exists. The rule
// and the measurement are in runtime_ddl_test.go.
//
// The error is no longer discarded. A failed seed makes hunt()'s SELECT find no
// row, hunt() reads that as "state missing — skip", and the retro rule hunter
// then does nothing at all, every tick, with nothing said anywhere.
func (h *RetroRuleHunter) ensureState(ctx context.Context) error {
	if _, err := h.pool.Exec(ctx,
		`INSERT INTO retro_rule_state (id) VALUES (1) ON CONFLICT (id) DO NOTHING`); err != nil {
		return fmt.Errorf("状態行を用意できませんでした: %w", err)
	}
	return nil
}

func (h *RetroRuleHunter) hunt(ctx context.Context) {
	h.batch = newAlertNotifyBatch(h.notifier, "RetroRuleHunter", "遡及ルール照合", retroNotifyPerPass)
	defer h.batch.flush()

	if err := h.ensureState(ctx); err != nil {
		fail(ctx, err, "レトロルールハンター: 状態を用意できないため今回のパスを見送ります")
		return
	}

	var watermark time.Time
	if err := h.pool.QueryRow(ctx, `SELECT last_rule_ts FROM retro_rule_state WHERE id=1`).Scan(&watermark); err != nil {
		// 行が無いのか読めなかったのか、どちらでも「今回は何もしない」で
		// 戻ります。前者は初回、後者は毎回です。区別が付かないと、
		// レトロハントが一度も走っていないことに気づけません。
		fail(ctx, err, "レトロハント: 基準時刻を読めないため何もしませんでした")
		return
	}

	// Rule IDs enabled since the watermark = the "new" rules to retro-hunt.
	newRules := map[string]struct{}{}
	var maxTS time.Time = watermark
	rows, err := h.pool.Query(ctx,
		`SELECT id::text, created_at FROM rules WHERE enabled = true AND created_at > $1 ORDER BY created_at`, watermark)
	if err != nil {
		// 黙って戻ると、回らなかった回と何も無かった回が同じになります。
		fail(ctx, err, "レトロハント: 対象を取得できませんでした")
		return
	}
	for rows.Next() {
		var id string
		var ts time.Time
		if rows.Scan(&id, &ts) == nil {
			newRules[id] = struct{}{}
			if ts.After(maxTS) {
				maxTS = ts
			}
		}
	}
	// 切り詰められても取りこぼしはありません。この問い合わせは created_at 昇順
	// なので、落ちるのは常に新しい側で、maxTS はそれより手前に留まります。
	// 読めなかったルールは watermark の先にあるまま、次回に回ります。
	if err := rows.Err(); err != nil {
		fail(ctx, err, "レトロルールハンター: 新規ルールの走査が途中で終わりました。"+
			"残りは次回のパスで処理されます")
	}
	rows.Close()

	if len(newRules) == 0 {
		return
	}
	slog.Info("レトロルールハンター: 新規ルールを履歴照合します", "rules", len(newRules))

	evRows, err := h.pool.Query(ctx,
		// tenant_id の NULL は古い行で、events ビュー（migration 469）と同じく既定テナントと読む。
		`SELECT event_id::text, agent_id::text, raw_data, time,
		        COALESCE(tenant_id, '`+store.DefaultTenantID+`'::uuid)::text
		   FROM events
		  WHERE event_type = 'process' AND time > NOW() - $1::interval
		  ORDER BY time DESC LIMIT $2`,
		fmt.Sprintf("%d seconds", int(h.lookback.Seconds())), h.maxEvents)
	if err != nil {
		fail(ctx, err, "レトロハント: 過去イベントを取得できませんでした")
		return
	}
	defer evRows.Close()

	created := 0
	for evRows.Next() {
		if created >= h.maxAlerts {
			break
		}
		var eventID, agentID, tenant string
		var raw []byte
		var ts time.Time
		if evRows.Scan(&eventID, &agentID, &raw, &ts, &tenant) != nil {
			continue
		}
		flat := map[string]interface{}{}
		if json.Unmarshal(raw, &flat) != nil {
			continue
		}
		if _, ok := flat["platform"]; !ok {
			flat["platform"] = "linux"
		}
		matches, err := h.eval.EvaluateForTenant(ctx, flat, tenant)
		if err != nil {
			// このイベントは新しいルールと照合されません。飛ばすと、
			// watermark は「照合済み」として進みます。二度と戻りません。
			fail(ctx, err, "レトロハント: イベントを評価できませんでした", "event", eventID)
			continue
		}
		for _, m := range matches {
			// 相関にだけ使う Sigma の一致（RuleMatch.CorrelationOnly）は書かない。
			// DB の Sigma は api が持つので、ここで書くと api の担当分を重ねる。
			if m.CorrelationOnly {
				continue
			}
			if _, isNew := newRules[m.RuleID]; !isNew {
				continue // only alert for rules newer than the event
			}
			ok, err := h.createRetroRuleAlert(ctx, eventID, agentID, m, ts)
			if err != nil {
				// 重複確認が読めないまま進めると、同じ（イベント, ルール）の
				// アラートを重複して作る（P4-23）。watermark を進めずに打ち切り、
				// 次回のパスでやり直す。
				fail(ctx, err, "レトロルールハンター: アラートの重複確認か書き込みに失敗しました。"+
					"watermark を進めず、次回のパスでやり直します",
					"rules", len(newRules), "alerts", created)
				return
			}
			if ok {
				created++
			}
		}
	}
	// ここは取りこぼしになります。watermark は「このルール群は履歴と
	// 照合し終えた」という宣言なので、履歴を読み切れないまま進めると、
	// 走査できなかった区間はそのルールにとって永久に未照合のまま
	// 「照合済み」になります。進めなければ次回やり直せます。
	if err := evRows.Err(); err != nil {
		fail(ctx, err, "レトロルールハンター: 履歴の走査が途中で終わりました。"+
			"watermark を進めず、次回のパスでやり直します",
			"rules", len(newRules), "alerts", created)
		return
	}

	if created > 0 {
		slog.Warn("レトロルールハンター: 過去のイベントに新規ルール一致を検出", "alerts", created)
	}

	// Advance the watermark past the newest rule processed.
	// **書けないと watermark が進まず、次回も同じ区間を走ります。**
	// 取りこぼしはしませんが、進んでいないことは外から分かりません。
	if _, err := h.pool.Exec(ctx,
		`UPDATE retro_rule_state SET last_rule_ts = $1 WHERE id = 1`, maxTS); err != nil {
		fail(ctx, err, "レトロルールハンター: watermark を進められませんでした")
	}
}

// createRetroRuleAlert returns true when a new alert row was written; error only
// when the dedup check itself could not be read (the caller stops the pass).
func (h *RetroRuleHunter) createRetroRuleAlert(ctx context.Context, eventID, agentID string, m *detectionrules.RuleMatch, occurredAt time.Time) (bool, error) {
	// Dedup: one retro alert per (event, rule).
	var existing int
	if err := h.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM alerts WHERE source='retro_rule' AND description LIKE $1`,
		"%"+eventID+"%"+m.RuleName+"%").Scan(&existing); err != nil {
		return false, fmt.Errorf("重複確認を読めません: %w", err)
	}
	if existing > 0 {
		return false, nil
	}
	sev := m.Severity
	if sev < 1 {
		sev = 3
	}
	title := "[RETRO] 過去のイベントに新規ルール一致: " + m.RuleName
	desc := fmt.Sprintf("レトロアクティブ照合: 発生後に追加された検知ルール「%s」が過去の process イベントに一致。発生時刻: %s\n\nイベントID: %s / ルール: %s",
		m.RuleName, occurredAt.Format("2006-01-02 15:04:05 MST"), eventID, m.RuleName)

	// どの規則が過去に当たったのかを alerts.rule_key に残す（台帳 P4-28）。
	// 遡りは rules 表の規則なので rule:<id>。rule_id 列は書かない —— この経路の
	// 既存の数え方（source='retro_rule'）をリアルタイムの発火数へ混ぜないため。
	ruleKey := store.ResolveAlertRuleKey(m.RuleKey, m.RuleID)

	// テナントも返させる（通知の宛先とまとめの数え分けに使う。alert_notify.go）。
	var alertID, tenantID string
	var err error
	if agentID != "" && agentID != "00000000-0000-0000-0000-000000000000" {
		err = h.pool.QueryRow(ctx,
			`INSERT INTO alerts (id, title, severity, status, agent_id, description, source, created_at, tenant_id, rule_key)
			 VALUES (gen_random_uuid(), $1, $2, 'open', $3::uuid, $4, 'retro_rule', NOW(), `+store.AlertTenantFromAgentSQL("$3::uuid")+`, NULLIF($5::text, '')) RETURNING id::text, COALESCE(tenant_id::text, '')`,
			title, sev, agentID, desc, ruleKey).Scan(&alertID, &tenantID)
	} else {
		err = h.pool.QueryRow(ctx,
			`INSERT INTO alerts (id, title, severity, status, description, source, created_at, rule_key)
			 VALUES (gen_random_uuid(), $1, $2, 'open', $3, 'retro_rule', NOW(), NULLIF($4::text, '')) RETURNING id::text, COALESCE(tenant_id::text, '')`,
			title, sev, desc, ruleKey).Scan(&alertID, &tenantID)
	}
	if err != nil {
		// 以前は記録だけして次へ進み、watermark が進んで二度と作られなかった。
		// 呼び手が watermark を進めずに打ち切る。
		return false, fmt.Errorf("レトロルールのアラートを書けません（%s）: %w", m.RuleName, err)
	}
	h.batch.add(retroAlertNotification(alertID, tenantID, title, sev, "遡及ルール照合: "+m.RuleName, desc))
	return true, nil
}
