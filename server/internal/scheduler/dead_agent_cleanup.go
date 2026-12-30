package scheduler

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/edr-platform/server/internal/metrics"
	"log/slog"
	"time"

	"github.com/edr-platform/server/internal/store"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"
)

// DeadAgentCleanup marks agents that haven't been seen for 30+ days as inactive
// and creates alerts for agents that have been offline for 24+ hours.
type DeadAgentCleanup struct {
	pool *pgxpool.Pool
	nc   *nats.Conn
}

func NewDeadAgentCleanup(pool *pgxpool.Pool, nc *nats.Conn) *DeadAgentCleanup {
	return &DeadAgentCleanup{pool: pool, nc: nc}
}

func (d *DeadAgentCleanup) Run(ctx context.Context) {
	// Run daily, first check after 5 minutes
	timer := time.NewTimer(5 * time.Minute)
	defer timer.Stop()
	ticker := time.NewTicker(24 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			trackRun(ctx, "dead_agent_cleanup", d.cleanup)
		case <-ticker.C:
			trackRun(ctx, "dead_agent_cleanup", d.cleanup)
		}
	}
}

func (d *DeadAgentCleanup) cleanup(ctx context.Context) {
	// 1. Check if agents table exists
	var tableExists bool
	err := d.pool.QueryRow(ctx,
		`SELECT EXISTS (
			SELECT 1 FROM pg_tables
			WHERE schemaname = 'public' AND tablename = 'agents'
		)`,
	).Scan(&tableExists)
	if err != nil {
		fail(ctx, err, "デッドエージェントクリーンアップ: agentsテーブル確認失敗")
		return
	}
	if !tableExists {
		slog.Debug("デッドエージェントクリーンアップ: agentsテーブルが存在しません。スキップします")
		return
	}

	// 2. Mark 30-day-inactive agents as inactive
	tag, err := d.pool.Exec(ctx,
		`UPDATE agents
		 SET status = 'inactive'
		 WHERE status = 'offline'
		   AND last_seen < NOW() - INTERVAL '30 days'`,
	)
	if err != nil {
		fail(ctx, err, "デッドエージェントクリーンアップ: 非アクティブ化クエリ失敗")
	} else {
		count := tag.RowsAffected()
		if count > 0 {
			slog.Info("デッドエージェントクリーンアップ: 30日間オフラインのエージェントを非アクティブ化",
				"count", count)
		}
	}

	// 3. For extended-offline agents (>24h but <30 days), alert once per outage.
	//
	// **1 回の停止につき 1 件。** 最後の連絡（last_seen）より後に作った通知が
	// あれば、状態を問わず（人が閉じた後も）作り直さない。端末が戻れば last_seen が
	// 進むので、次に止まったときはまた 1 件出る。
	//
	// ★**件名では照合しない。** 以前は英語の件名（agent offline）で探していたが、
	// 作る件名は日本語なので一度も当たらず、api の起動のたびに台数分が増えた
	// （検証 EC2 で 14 日に 144 件、2026-12-26 実測）。
	rows, err := d.pool.Query(ctx,
		`SELECT ag.id::text, ag.hostname
		 FROM agents ag
		 WHERE ag.status = 'offline'
		   AND ag.last_seen < NOW() - INTERVAL '24 hours'
		   AND ag.last_seen > NOW() - INTERVAL '30 days'
		   AND NOT EXISTS (
		       SELECT 1 FROM alerts al
		        WHERE al.agent_id = ag.id
		          AND al.source = 'dead_agent_cleanup'
		          AND al.created_at > ag.last_seen)
		 LIMIT 50`,
	)
	if err != nil {
		fail(ctx, err, "デッドエージェントクリーンアップ: 長時間オフラインエージェント取得失敗")
		return
	}
	defer rows.Close()

	alertsCreated := 0
	for rows.Next() {
		var agentID, hostname string
		if err := rows.Scan(&agentID, &hostname); err != nil {
			fail(ctx, err, "デッドエージェントクリーンアップ: 行スキャン失敗")
			continue
		}

		// Insert new alert
		title := fmt.Sprintf("エージェント長時間オフライン: %s", hostname)
		desc := fmt.Sprintf("エージェント %s が24時間以上オフラインです。確認が必要です。", hostname)

		var alertID string
		err = d.pool.QueryRow(ctx,
			`INSERT INTO alerts (rule_key, agent_id, title, description, severity, status, source, tenant_id)
			 VALUES ('detector:dead_agent_cleanup', $1::uuid, $2, $3, 5, 'open', 'dead_agent_cleanup', `+store.AlertTenantFromAgentSQL("$1::uuid")+`)
			 RETURNING id::text`,
			agentID, title, desc,
		).Scan(&alertID)
		if err != nil {
			metrics.AlertDropped("dead_agent", err, hostname)
			continue
		}

		alertsCreated++

		// Publish NATS alerts.new
		if d.nc != nil {
			payload := map[string]interface{}{
				"id":          alertID,
				"agent_id":    agentID,
				"title":       title,
				"description": desc,
				"severity":    5,
				"status":      "open",
			}
			data, _ := json.Marshal(payload)
			if pubErr := d.nc.Publish("alerts.new", data); pubErr != nil {
				fail(ctx, pubErr, "デッドエージェントクリーンアップ: NATSパブリッシュ失敗",
					"alert_id", alertID)
			}
		}
	}
	if err := rows.Err(); err != nil {
		fail(ctx, err, "長時間オフラインエージェントの走査が途中で終わりました。アラートが作られないエージェントがあります")
	}

	if alertsCreated > 0 {
		slog.Info("デッドエージェントクリーンアップ: 長時間オフラインアラート作成完了",
			"alerts_created", alertsCreated)
	}

	slog.Debug("デッドエージェントクリーンアップ: 完了")
}
