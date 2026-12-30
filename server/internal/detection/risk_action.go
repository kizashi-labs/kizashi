package detection

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/notification"
	"github.com/edr-platform/server/internal/safego"
	"github.com/edr-platform/server/internal/store"
	"github.com/edr-platform/server/internal/tick"
)

// RiskCommander is implemented by any component that can isolate an agent.
type RiskCommander interface {
	IsolateAgent(ctx context.Context, agentID, reason string) error
}

// RiskActionMonitor periodically checks whether any active agents have exceeded
// a configured risk-score threshold and isolates them automatically.
type RiskActionMonitor struct {
	pool      *pgxpool.Pool
	commander RiskCommander

	// failed は隔離に失敗したエージェント。2分ごとに再試行するので、
	// 失敗するたびにアラートを立てると同じ内容が延々と積まれます。
	// 最初の失敗で1件立て、成功するか対象から外れるまで黙ります。
	mu     sync.Mutex
	failed map[string]bool

	// saveAlertFn はアラート保存の差し替え口。既定は saveAlert です。
	// 「隔離に失敗したときアラートを立てる」かどうかは、データベース抜きで
	// 確かめられなければ、立てるのをやめても誰も気づけません。
	saveAlertFn func(*StoredAlert) error

	// notifier は通知チャンネル（台帳 P4-18）。nil なら通知しない。
	// 自動隔離とその失敗はどちらも深刻度 10 で、**SOC が今すぐ知るべき事象**
	// だが、2026-12-04 まで alerts に書くだけで誰にも届いていなかった。
	notifier AlertNotifier
}

// WithNotifier は作ったアラートの通知先を設定する（台帳 P4-18）。
//
// 量は嵐にならない: 成功は隔離 1 回につき 1 件、失敗は「最初の失敗で 1 件、
// 成功するか対象から外れるまで黙る」（markFailed）。
func (m *RiskActionMonitor) WithNotifier(n AlertNotifier) *RiskActionMonitor {
	m.notifier = n
	return m
}

// NewRiskActionMonitor creates a new RiskActionMonitor.
func NewRiskActionMonitor(pool *pgxpool.Pool, commander RiskCommander) *RiskActionMonitor {
	return &RiskActionMonitor{pool: pool, commander: commander, failed: map[string]bool{}}
}

// Run checks every 2 minutes for agents that exceed configured risk thresholds.
// It blocks until ctx is cancelled.
func (m *RiskActionMonitor) Run(ctx context.Context) {
	// **窓の長さは ticker と同じ変数から渡す。** 2 か所に数字を書くと、
	// 片方だけ直したときに「毎回弾かれる」か「二重に走る」が静かに起きる。
	const every = 2 * time.Minute

	// Run once immediately at startup
	tick.Exclusive(ctx, m.pool, "risk_action_monitor", every, m.runOnce)

	ticker := time.NewTicker(every)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tick.Exclusive(ctx, m.pool, "risk_action_monitor", every, m.runOnce)
		}
	}
}

type riskMatch struct {
	agentID   string
	riskScore int
}

// riskScoreQuery — 隔離の対象になる端末とそのリスクスコア。
//
// ★**`alerts` と `vulnerabilities` を同じ FROM に LEFT JOIN しないこと。**
// 両方とも端末に対して多なので、同じ `agent_id` で掛け合わさり、端末ごとに
// 「アラート数 × 脆弱性数」の行が出る。2026-11-12 に検証 EC2 で測った実数:
//
//	9ed28fec… alerts 682,078 × vulns 664 → 452,899,792 行
//	online 4 台の合計                    → 455,885,533 行
//
// 影響は 2 つあり、どちらも実害だった:
//
//	遅い   —— 掛け算のまま走らせると **120 秒で打ち切り（完走しない）**。
//	         分けて集計すると **107ms**。この 1 本が 2 分ごとに postgres の
//	         1 コアを飽和させ、同時刻の /api/v1/ueba/summary が 7.4 秒 →
//	         52.1 秒、/api/v1/alerts/stats が 1.0〜2.8 秒になっていた。
//	誤る   —— `COUNT(al.id)` が脆弱性の行数ぶん水増しされる（逆も同じ）。
//	         リスクスコアが実際より大きく出るので、**閾値を越えていない端末を
//	         自動隔離しうる**。
//
// なので端末ごとの集計を先に別々に済ませ、そのあとで足す。
// （UEBA のエンティティ異常は既にこの形で、同じ規模を 44ms で返している。）
//
// ★`DISTINCT ON` に `ORDER BY` を付けた。以前は無く、複数の規則が当たった
// ときにどの行が選ばれるか不定だった（スコアは同じなので結果は同じだが、
// 読む人に「不定」と分からない形だった）。閾値の小さい規則を選ぶ。
const riskScoreQuery = `
	WITH alert_pts AS (
		SELECT agent_id,
		       COUNT(*) FILTER (WHERE severity >= 9) * 25 +
		       COUNT(*) FILTER (WHERE severity >= 7 AND severity < 9) * 15 +
		       COUNT(*) FILTER (WHERE severity >= 4 AND severity < 7) * 5 AS pts
		FROM alerts
		WHERE status IN ('open','investigating')
		GROUP BY agent_id
	), vuln_pts AS (
		SELECT agent_id,
		       COUNT(*) FILTER (WHERE severity = 'critical') * 20 +
		       COUNT(*) FILTER (WHERE severity = 'high')     * 10 AS pts
		FROM vulnerabilities
		WHERE status = 'open'
		GROUP BY agent_id
	), scored AS (
		SELECT a.id,
		       LEAST(COALESCE(al.pts,0) + COALESCE(v.pts,0), 100)::int AS risk_score
		FROM agents a
		LEFT JOIN alert_pts al ON al.agent_id = a.id
		LEFT JOIN vuln_pts  v  ON v.agent_id  = a.id
		-- status = 'online' は status != 'isolated' を含む（隔離済みは online でない）
		WHERE a.status = 'online'
	)
	SELECT DISTINCT ON (s.id)
	       s.id::text,
	       s.risk_score
	FROM scored s
	CROSS JOIN risk_action_rules r
	WHERE r.enabled = true
	  AND r.action = 'isolate'
	  AND s.risk_score >= r.threshold
	ORDER BY s.id, r.threshold
`

func (m *RiskActionMonitor) runOnce(ctx context.Context) {
	// 隔離の規則が有効な端末のうち、リスクスコアが閾値に届いたものを拾う。
	// スコアは保存せずその場で計算する（/risk-score と同じ式）。
	rows, err := m.pool.Query(ctx, riskScoreQuery)
	if err != nil {
		tick.FailComponent(ctx, "risk_action", err, "RiskActionMonitor: クエリエラー")
		return
	}
	defer rows.Close()

	var matches []riskMatch
	for rows.Next() {
		var m riskMatch
		if err := rows.Scan(&m.agentID, &m.riskScore); err != nil {
			tick.Fail(ctx, err, "RiskActionMonitor: 行スキャンエラー")
			continue
		}
		matches = append(matches, m)
	}
	if err := rows.Err(); err != nil {
		tick.Fail(ctx, err, "RiskActionMonitor: 行イテレーションエラー")
	}

	m.applyIsolations(ctx, matches)
}

// applyIsolations isolates each match and records what happened either way.
//
// Split out of runOnce because runOnce needs a database to reach it. With the
// loop inline, deleting the failure alert or the success reset changed no test
// — which is the same "the check is there but nothing can see it" the rest of
// this package has been about.
func (m *RiskActionMonitor) applyIsolations(ctx context.Context, matches []riskMatch) {
	for _, match := range matches {
		reason := fmt.Sprintf("リスクスコア自動隔離: スコア %d がしきい値を超えました", match.riskScore)
		if err := m.commander.IsolateAgent(ctx, match.agentID, reason); err != nil {
			// 成功したときだけ severity 10 のアラートを立て、失敗は
			// ログだけでした。つまり SOC から見える記録は、封じ込めが
			// 効いたときにしか存在しません。高リスクの端末を隔離しようと
			// して隔離できなかったことは、画面上のどこにも出ませんでした。
			tick.Fail(ctx, err, "RiskActionMonitor: 自動隔離に失敗しました",
				"agent_id", match.agentID,
				"risk_score", match.riskScore,
			)
			if m.markFailed(match.agentID) {
				m.saveFailureAlert(ctx, match, err)
			}
			continue
		}
		m.clearFailed(match.agentID)

		// Record an alert explaining the auto-isolation
		alert := &StoredAlert{
			RuleKey: detectorKey("risk_auto_isolate"),
			Source:  AlertSourceRiskAction,
			ID:      generateAlertID(),
			AgentID: match.agentID,
			// RuleID は空: alerts.rule_id は uuid 型。非UUID文字列は 22P02 で
			// INSERT 失敗し自動隔離アラートが保存されない。識別は RuleName が担う。
			RuleName:    "リスクスコア自動隔離",
			Severity:    10,
			Status:      "open",
			Title:       fmt.Sprintf("リスクスコアしきい値超過による自動隔離 (スコア: %d)", match.riskScore),
			Description: reason,
			CreatedAt:   time.Now(),
			UpdatedAt:   time.Now(),
		}
		if err := m.storeAlert(ctx, alert); err != nil {
			tick.Fail(ctx, err, "RiskActionMonitor: アラートの保存に失敗しました",
				"agent_id", match.agentID,
			)
		}

		slog.Info("RiskActionMonitor: エージェントを自動隔離しました",
			"risk_score", match.riskScore,
		)
	}
}

// saveAlert inserts a minimal alert row directly via the pool.
// markFailed records a failed isolation and reports whether this is the first
// one for that agent since it last succeeded. The monitor retries every two
// minutes, so alerting on each attempt would bury the first report under
// copies of itself.
func (m *RiskActionMonitor) markFailed(agentID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failed == nil {
		m.failed = map[string]bool{}
	}
	if m.failed[agentID] {
		return false
	}
	m.failed[agentID] = true
	return true
}

func (m *RiskActionMonitor) clearFailed(agentID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.failed, agentID)
}

// saveFailureAlert records that containment was attempted and did not happen.
//
// Same severity as the success alert on purpose: an endpoint over the
// threshold that is still on the network is not a lesser event than one that
// was taken off it.
func (m *RiskActionMonitor) saveFailureAlert(ctx context.Context, match riskMatch, cause error) {
	alert := &StoredAlert{
		RuleKey:     detectorKey("risk_auto_isolate_failed"),
		Source:      AlertSourceRiskAction,
		ID:          generateAlertID(),
		AgentID:     match.agentID,
		RuleName:    "リスクスコア自動隔離の失敗",
		Severity:    10,
		Status:      "open",
		Title:       fmt.Sprintf("自動隔離に失敗しました (スコア: %d)", match.riskScore),
		Description: fmt.Sprintf("リスクスコア %d がしきい値を超えたため自動隔離を試みましたが失敗しました。この端末はまだネットワークに接続されています。原因: %v", match.riskScore, cause),
		CreatedAt:   time.Now(),
		UpdatedAt:   time.Now(),
	}
	if err := m.storeAlert(ctx, alert); err != nil {
		tick.Fail(ctx, err, "RiskActionMonitor: 自動隔離失敗のアラートを保存できませんでした",
			"agent_id", match.agentID)
	}
}

// storeAlert routes through saveAlertFn when a test has supplied one.
func (m *RiskActionMonitor) storeAlert(ctx context.Context, a *StoredAlert) error {
	var err error
	if m.saveAlertFn != nil {
		err = m.saveAlertFn(a)
	} else {
		err = m.saveAlert(ctx, a)
	}
	if err == nil {
		m.notifyStored(a)
	}
	return err
}

// notifyStored は書けたアラートを通知チャンネルへ送る。heartbeat・脆弱性スキャンと
// 同じく別 goroutine・別 context で送り、送れなくてもアラートは巻き戻さない。
// 書けなかったアラートは送らない（通知のリンク先が無い）。
func (m *RiskActionMonitor) notifyStored(a *StoredAlert) {
	if m.notifier == nil || a == nil {
		return
	}
	n := &notification.AlertNotification{
		AlertID:   a.ID,
		Title:     a.Title,
		Severity:  a.Severity,
		Status:    a.Status,
		RuleName:  a.RuleName,
		Summary:   a.Description,
		Hostname:  a.AgentID,
		CreatedAt: a.CreatedAt,
	}
	safego.Go("detection.RiskActionMonitor.notify", func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if r := m.notifier.Notify(ctx, n); r.Eligible == 0 {
			slog.Debug("RiskActionMonitor: 対象の通知チャンネルがありません",
				"alert", a.ID, "severity", a.Severity)
		}
	})
}

func (m *RiskActionMonitor) saveAlert(ctx context.Context, a *StoredAlert) error {
	// alerts テーブルに rule_name 列は無い(表示名は rules への JOIN か title が担う)。
	// 以前は存在しない列を指定していて INSERT が常に 42703 で失敗し、自動隔離の
	// アラートが一度も保存されていなかった。rule_id は uuid 型なので空は NULL に。
	_, err := m.pool.Exec(ctx, `
		INSERT INTO alerts (id, agent_id, rule_id, severity, status, title, description, created_at, updated_at, source, tenant_id, rule_key)
		VALUES ($1::uuid, $2::uuid, NULLIF($3, '')::uuid, $4, $5, $6, $7, $8, $9,
			COALESCE(NULLIF($10::TEXT, ''), 'custom'), `+store.AlertTenantFromAgentSQL("$2::uuid")+`,
			`+store.AlertRuleKeySQL("$11::text")+`)
		ON CONFLICT (id) DO NOTHING`,
		a.ID, a.AgentID, a.RuleID,
		a.Severity, a.Status, a.Title, a.Description,
		a.CreatedAt, a.UpdatedAt, a.Source, store.ResolveAlertRuleKey(a.RuleKey, a.RuleID),
	)
	return err
}
