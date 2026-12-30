package scheduler

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"

	"github.com/edr-platform/server/internal/store"
)

// AlertDigestSender sends periodic alert digest summaries via NATS.
type AlertDigestSender struct {
	pool *pgxpool.Pool
	nc   *nats.Conn
}

// NewAlertDigestSender creates a new AlertDigestSender.
func NewAlertDigestSender(pool *pgxpool.Pool, nc *nats.Conn) *AlertDigestSender {
	return &AlertDigestSender{pool: pool, nc: nc}
}

// Run ticks every minute and sends the daily digest at 23:00 UTC (08:00 JST),
// plus the weekly one on Sunday 23:00 UTC (Monday 08:00 JST).
//
// ★**trackRun は毎分呼びます。送信したときだけではありません。**
//
// 以前は `if h == 23 { trackRun(...) }` と書いてあり、**23 時台の 60 分間に
// 60 回**数えて、残り 23 時間は 1 回も数えませんでした。これが 2 つの害を
// 出していました。
//
//  1. **ダイジェストが 1 日 60 通**送られていた。実測 (2026-09-15, 検証EC2の
//     alert_digest_runs): daily が毎日きっかり 60 行、weekly も日曜に 60 行。
//     09-06 から 09-14 まで 1 日も欠けずに 60。設計は「1 日 1 通」です。
//
//  2. **EDRSchedulerStalled が毎日誤爆する。** あのルールは
//     「起動してからの時間 ÷ 回った回数」を平均周期とみなします。60 回が
//     1 時間に固まっていると平均 19.6 分と出て、閾値は約 59 分。バーストの
//     間隔は 23 時間なので、**0 時台から翌 23 時まで鳴り続けます**。
//     反映した当日にそのまま pending になりました。
//
// heartbeat.go が書いているとおり `edr_scheduler_runs_total` は
// **「ワーカーが回ったか」**であって「仕事をしたか」ではありません
// （"trackRun increments whether the tick renewed forty certificates or
// returned on its first query error"）。毎分の tick を毎分数えれば、
// 周期は一様になり自己較正が成り立ちます。
func (s *AlertDigestSender) Run(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			trackRun(ctx, "alert_digest_sender", s.tick)
		}
	}
}

// tick は 1 分ごとの 1 周回です。送信の可否はこの中で決めます。
func (s *AlertDigestSender) tick(ctx context.Context) {
	now := time.Now().UTC()
	if now.Hour() != 23 {
		return
	}

	// Daily digest: fires at 23:00 UTC (= 08:00 JST)
	if !s.alreadySent(ctx, "daily", now) {
		s.sendDailyDigest(ctx)
	}
	// Weekly digest: fires on Sunday 23:00 UTC (= Monday 08:00 JST)
	if now.Weekday() == time.Sunday && !s.alreadySent(ctx, "weekly", now) {
		s.sendWeeklyDigest(ctx)
	}
}

// alreadySent は、その日ぶんが既に送られているかを alert_digest_runs で見ます。
//
// **プロセス内の変数では足りません。** 23 時台に再起動すると、覚えていた
// 「送信済み」が消えてもう一度送ります。送信の記録は DB にあるので、
// そこを見るのが唯一ずれない判定です。
//
// `status <> 'failed'` で失敗行は数えません。取得に失敗した回は
// 「送った」ことにせず、次の分で組み直せるようにするためです。
//
// **読めなかったときは送りません。** 送る側に倒すと、DB が不調な間じゅう
// 毎分送ることになり、いま直している不具合をそのまま再現します。代わりに
// fail で記録するので、edr_scheduler_failures_total が伸びて
// last_success が止まり、外から見えます。
func (s *AlertDigestSender) alreadySent(ctx context.Context, digestType string, now time.Time) bool {
	startOfDay := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)

	var n int
	if err := s.pool.QueryRow(ctx, `
		SELECT COUNT(*) FROM alert_digest_runs
		WHERE type = $1 AND sent_at >= $2 AND status <> 'failed'`,
		digestType, startOfDay).Scan(&n); err != nil {
		fail(ctx, err, "ダイジェストの送信済み判定に失敗しました。この回は送りません")
		return true
	}
	return n > 0
}

// alertsTableExists checks if the alerts table exists.
func (s *AlertDigestSender) alertsTableExists(ctx context.Context) bool {
	return store.TableIsThere(ctx, s.pool, "alerts")
}

type digestAgentEntry struct {
	AgentID string `json:"agent_id"`
	Count   int    `json:"count"`
}

type digestAlertEntry struct {
	Title string `json:"title"`
	Count int    `json:"count"`
}

type digestPayload struct {
	Period    string             `json:"period"`
	Date      string             `json:"date"`
	Critical  int                `json:"critical"`
	High      int                `json:"high"`
	Medium    int                `json:"medium"`
	Low       int                `json:"low"`
	TopAgents []digestAgentEntry `json:"top_agents"`
	TopAlerts []digestAlertEntry `json:"top_alerts"`
	Total     int                `json:"total"`
}

func (s *AlertDigestSender) buildDigest(ctx context.Context, period string, since time.Time) (*digestPayload, error) {
	if !s.alertsTableExists(ctx) {
		return nil, fmt.Errorf("alerts table does not exist")
	}

	// Count alerts by severity bucket
	// **数えられなかった 0 を、そのままダイジェストに書いていました。**
	// 「Critical 0件」は読んだ人にとって最も安心できる行で、読めなかった
	// こととは区別がつきません。数えられないなら組み立てません。
	var critical, high, medium, low int
	for _, c := range []struct {
		what string
		sql  string
		into *int
	}{
		{"critical", `SELECT COUNT(*) FROM alerts WHERE created_at >= $1 AND severity >= 9`, &critical},
		{"high", `SELECT COUNT(*) FROM alerts WHERE created_at >= $1 AND severity >= 7 AND severity < 9`, &high},
		{"medium", `SELECT COUNT(*) FROM alerts WHERE created_at >= $1 AND severity >= 5 AND severity < 7`, &medium},
		{"low", `SELECT COUNT(*) FROM alerts WHERE created_at >= $1 AND severity < 5`, &low},
	} {
		if err := s.pool.QueryRow(ctx, c.sql, since).Scan(c.into); err != nil {
			return nil, fmt.Errorf("%s のアラート数を数えられません: %w", c.what, err)
		}
	}

	total := critical + high + medium + low

	// Top 5 agents by alert count
	rows, err := s.pool.Query(ctx,
		`SELECT agent_id::text, COUNT(*) AS cnt
		 FROM alerts
		 WHERE created_at >= $1 AND agent_id IS NOT NULL
		 GROUP BY agent_id
		 ORDER BY cnt DESC
		 LIMIT 5`, since)
	var topAgents []digestAgentEntry
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var e digestAgentEntry
			if scanErr := rows.Scan(&e.AgentID, &e.Count); scanErr == nil {
				topAgents = append(topAgents, e)
			}
		}
		if err := rows.Err(); err != nil {
			return nil, fmt.Errorf("トップエージェントの走査に失敗しました: %w", err)
		}
	}
	if topAgents == nil {
		topAgents = []digestAgentEntry{}
	}

	// Top 3 alert types by title
	rows2, err := s.pool.Query(ctx,
		`SELECT title, COUNT(*) AS cnt
		 FROM alerts
		 WHERE created_at >= $1
		 GROUP BY title
		 ORDER BY cnt DESC
		 LIMIT 3`, since)
	var topAlerts []digestAlertEntry
	if err == nil {
		defer rows2.Close()
		for rows2.Next() {
			var e digestAlertEntry
			if scanErr := rows2.Scan(&e.Title, &e.Count); scanErr == nil {
				topAlerts = append(topAlerts, e)
			}
		}
		if err := rows2.Err(); err != nil {
			return nil, fmt.Errorf("トップアラート種別の走査に失敗しました: %w", err)
		}
	}
	if topAlerts == nil {
		topAlerts = []digestAlertEntry{}
	}

	return &digestPayload{
		Period:    period,
		Date:      time.Now().UTC().Format("2006-01-02"),
		Critical:  critical,
		High:      high,
		Medium:    medium,
		Low:       low,
		TopAgents: topAgents,
		TopAlerts: topAlerts,
		Total:     total,
	}, nil
}

// recordRun persists one digest send into alert_digest_runs for the history UI.
// Best effort: a missing table (pre-migration-258) only logs a warning.
func (s *AlertDigestSender) recordRun(ctx context.Context, period string, totalAlerts int, status string) {
	// recipients_count from the persisted config for this period (0 if unset).
	recipients := 0
	var raw []byte
	if err := s.pool.QueryRow(ctx, `SELECT config FROM alert_digest_config WHERE id = 1`).Scan(&raw); err == nil {
		var cfg struct {
			Daily struct {
				Recipients []string `json:"recipients"`
			} `json:"daily"`
			Weekly struct {
				Recipients []string `json:"recipients"`
			} `json:"weekly"`
		}
		if json.Unmarshal(raw, &cfg) == nil {
			if period == "daily" {
				recipients = len(cfg.Daily.Recipients)
			} else {
				recipients = len(cfg.Weekly.Recipients)
			}
		}
	}
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO alert_digest_runs (type, recipients_count, total_alerts, status)
		VALUES ($1, $2, $3, $4)`, period, recipients, totalAlerts, status); err != nil {
		fail(ctx, err, "ダイジェスト実行履歴の記録に失敗しました")
	}
}

func (s *AlertDigestSender) sendDailyDigest(ctx context.Context) {
	since := time.Now().UTC().Add(-24 * time.Hour)
	payload, err := s.buildDigest(ctx, "daily", since)
	if err != nil {
		fail(ctx, err, "日次ダイジェスト: データ取得に失敗しました")
		s.recordRun(ctx, "daily", 0, "failed")
		return
	}
	defer s.recordRun(ctx, "daily", payload.Total, "delivered")

	msg := fmt.Sprintf(
		"[EDR Daily Digest] %s | Critical: %d, High: %d, Medium: %d, Low: %d | Total: %d",
		payload.Date, payload.Critical, payload.High, payload.Medium, payload.Low, payload.Total,
	)
	slog.Info("日次アラートダイジェスト", "date", payload.Date, "total", payload.Total,
		"critical", payload.Critical, "high", payload.High, "message", msg)

	if s.nc != nil {
		data, _ := json.Marshal(payload)
		if pubErr := s.nc.Publish("digest.daily", data); pubErr != nil {
			fail(ctx, pubErr, "digest.daily NATSパブリッシュに失敗しました")
		}
	}
}

func (s *AlertDigestSender) sendWeeklyDigest(ctx context.Context) {
	since := time.Now().UTC().Add(-7 * 24 * time.Hour)
	payload, err := s.buildDigest(ctx, "weekly", since)
	if err != nil {
		fail(ctx, err, "週次ダイジェスト: データ取得に失敗しました")
		s.recordRun(ctx, "weekly", 0, "failed")
		return
	}
	defer s.recordRun(ctx, "weekly", payload.Total, "delivered")

	msg := fmt.Sprintf(
		"[EDR Weekly Digest] Week of %s | Critical: %d, High: %d, Medium: %d, Low: %d | Total: %d",
		payload.Date, payload.Critical, payload.High, payload.Medium, payload.Low, payload.Total,
	)
	slog.Info("週次アラートダイジェスト", "date", payload.Date, "total", payload.Total,
		"critical", payload.Critical, "high", payload.High, "message", msg)

	if s.nc != nil {
		data, _ := json.Marshal(payload)
		if pubErr := s.nc.Publish("digest.weekly", data); pubErr != nil {
			fail(ctx, pubErr, "digest.weekly NATSパブリッシュに失敗しました")
		}
	}
}

// SendNow triggers a digest immediately for the given period ("daily" or "weekly").
func (s *AlertDigestSender) SendNow(ctx context.Context, period string) error {
	switch period {
	case "daily":
		s.sendDailyDigest(ctx)
	case "weekly":
		s.sendWeeklyDigest(ctx)
	default:
		return fmt.Errorf("unknown period: %s (use 'daily' or 'weekly')", period)
	}
	return nil
}
