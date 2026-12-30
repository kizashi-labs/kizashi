package scheduler

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/agentstatus"
)

// AssetCriticalityScorer periodically derives a 0-100 criticality score for each
// agent and stores it in asset_criticality_scores. The score is derived
// entirely from data the server already has — the agent's tags plus its open
// critical alerts and critical/high vulnerabilities — so no agent changes are
// needed. It also turns the compliance scorer's "asset criticality classified"
// evidence check (COUNT(*) > 0) into real data.
type AssetCriticalityScorer struct {
	pool *pgxpool.Pool
}

func NewAssetCriticalityScorer(pool *pgxpool.Pool) *AssetCriticalityScorer {
	return &AssetCriticalityScorer{pool: pool}
}

func (s *AssetCriticalityScorer) Run(ctx context.Context) {
	// Run once shortly after start, then every 6 hours.
	trackRun(ctx, "asset_criticality_scorer", s.calculate)
	ticker := time.NewTicker(6 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			trackRun(ctx, "asset_criticality_scorer", s.calculate)
		}
	}
}

// tagCriticalityBase returns the base criticality contributed by an agent's
// tags. High-value asset classes (domain controllers, servers, databases,
// production) weigh more; anything tagged at all beats an untagged endpoint.
func tagCriticalityBase(tags []string) int {
	base := 10
	for _, t := range tags {
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "domain_controller", "dc", "domain-controller":
			if base < 45 {
				base = 45
			}
		case "server", "database", "db", "production", "prod", "critical":
			if base < 30 {
				base = 30
			}
		case "workstation", "laptop", "desktop":
			if base < 15 {
				base = 15
			}
		}
	}
	return base
}

func (s *AssetCriticalityScorer) calculate(ctx context.Context) {
	var exists bool
	if err := s.pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM information_schema.tables
		   WHERE table_schema='public' AND table_name='asset_criticality_scores')`).Scan(&exists); err != nil || !exists {
		fail(ctx, err, "asset_criticality_scores テーブルが存在しません、スキップします")
		return
	}

	// Gather per-agent signals in one pass. Alert severity is on the 1-10 scale
	// (critical >= 9); vulnerability severity is a text label.
	rows, err := s.pool.Query(ctx, `
		-- ★**alerts と vulnerabilities を同じ FROM に LEFT JOIN しないこと。**
		-- 両方とも端末に対して多なので同じ agent_id で掛け合わさり、端末ごとに
		-- 「アラート数 × 脆弱性数」の行が出る。件数は相手の行数ぶん水増しされ、
		-- 遅さは桁で変わる（検証 EC2 の実測: 掛け算のまま 120 秒で打ち切り、
		-- 分けて集計すると 107ms。実数は 1 台で 682,078 × 664 = 4.5 億行）。
		WITH alert_counts AS (
			-- 'closed' は incidents の語彙で、alerts.status の CHECK
			-- (open|investigating|resolved|false_positive|auto_resolved) には無い。
			-- 除外したかったのは自動クローズ分なので 'auto_resolved'。以前の綴りでは
			-- この枝が一度も一致せず、自動解決済みのクリティカルアラートが
			-- 資産重要度スコアを押し上げ続けていた。
			SELECT agent_id, COUNT(*) AS crit_alerts
			FROM alerts
			WHERE severity >= 9
			  AND status NOT IN ('resolved','false_positive','auto_resolved')
			GROUP BY agent_id
		), vuln_counts AS (
			SELECT agent_id,
			       COUNT(*) FILTER (WHERE severity = 'critical') AS crit_vulns,
			       COUNT(*) FILTER (WHERE severity = 'high')     AS high_vulns
			FROM vulnerabilities
			WHERE status = 'open'
			GROUP BY agent_id
		)
		SELECT a.id::text,
		       COALESCE(a.tags, '{}'),
		       COALESCE(ac.crit_alerts,0) AS crit_alerts,
		       COALESCE(vc.crit_vulns,0)  AS crit_vulns,
		       COALESCE(vc.high_vulns,0)  AS high_vulns
		FROM agents a
		LEFT JOIN alert_counts ac ON ac.agent_id = a.id
		LEFT JOIN vuln_counts  vc ON vc.agent_id = a.id
		-- ★退役端末の重要度を**書き込まない**。ここは計算して
		-- asset_criticality_scores に残す側なので、絞らないと退役端末の
		-- 行が表に残り、あとから読む画面がそれを拾う。
		WHERE a.`+agentstatus.NotGoneSQL)
	if err != nil {
		fail(ctx, err, "資産重要度スコア: エージェント集計に失敗")
		return
	}
	defer rows.Close()

	type agentScore struct {
		id      string
		score   int
		factors map[string]int
	}
	var scored []agentScore
	for rows.Next() {
		var id string
		var tags []string
		var critAlerts, critVulns, highVulns int
		if err := rows.Scan(&id, &tags, &critAlerts, &critVulns, &highVulns); err != nil {
			continue
		}
		base := tagCriticalityBase(tags)
		score := base + critAlerts*5 + critVulns*10 + highVulns*3
		if score > 100 {
			score = 100
		}
		scored = append(scored, agentScore{
			id:    id,
			score: score,
			factors: map[string]int{
				"tag_base": base, "crit_alerts": critAlerts,
				"crit_vulns": critVulns, "high_vulns": highVulns,
			},
		})
	}
	if err := rows.Err(); err != nil {
		fail(ctx, err, "資産重要度スコア: 行スキャンに失敗")
		return
	}

	for _, a := range scored {
		factorsJSON, _ := json.Marshal(a.factors)
		if _, err := s.pool.Exec(ctx, `
			INSERT INTO asset_criticality_scores (agent_id, score, factors, calculated_at)
			VALUES ($1::uuid, $2, $3::jsonb, NOW())
			ON CONFLICT (agent_id) DO UPDATE SET
				score = EXCLUDED.score,
				factors = EXCLUDED.factors,
				calculated_at = NOW()`,
			a.id, a.score, string(factorsJSON)); err != nil {
			fail(ctx, err, "資産重要度スコアの保存に失敗", "agent", a.id)
		}
	}
	slog.Info("資産重要度スコアを更新しました", "agents", len(scored))
}
