package store

import (
	"context"
	"fmt"
	"time"
)

// AlertAggregateOptions は AggregateAlerts が返す内訳を選ぶ。
type AlertAggregateOptions struct {
	// ByDay は作成日（UTC の日付）ごとの件数を重大度別に返す。
	// 呼び出し側が期間（FromTime）を必ず渡すこと —— 期間の無い日別集計は
	// 全期間の日数ぶん行を返す。上限はハンドラが決める。
	ByDay bool
	// TopAgents は件数の多い端末を上から何台返すか。0 なら返さない。
	TopAgents int
}

// AlertAggregateCell は状態と重大度の組 1 つの件数。
type AlertAggregateCell struct {
	Status   string `json:"status"`
	Severity int    `json:"severity"`
	Count    int    `json:"count"`
}

// AlertAggregateDay は 1 日（UTC）の件数。
type AlertAggregateDay struct {
	Day        string      `json:"day"` // YYYY-MM-DD（UTC）
	Total      int         `json:"total"`
	BySeverity map[int]int `json:"by_severity"`
}

// AlertAggregateAgent は端末 1 台の件数。
type AlertAggregateAgent struct {
	AgentID string `json:"agent_id"`
	Count   int    `json:"count"`
}

// AlertAggregate は、一覧と同じ条件（buildAlertWhere）で絞ったアラートの
// **全件**を数えた結果。
//
// 一覧の 1 ページを画面で数えると、母集団は `per_page`（既定 20、上限 100）
// で切られる。見直し B2（2026-12-18）: リスクスコア・SOC メトリクス・端末の
// 健全性は `limit=500` / `limit=1000` を送っていたが、一覧は `limit` を
// 読まないので、**どの数字も先頭 20 件を母集団にしていた。**
type AlertAggregate struct {
	Total      int                   `json:"total"`
	BySeverity map[int]int           `json:"by_severity"`
	ByStatus   map[string]int        `json:"by_status"`
	Cells      []AlertAggregateCell  `json:"cells"`
	ByDay      []AlertAggregateDay   `json:"by_day,omitempty"`
	ByAgent    []AlertAggregateAgent `json:"by_agent,omitempty"`
}

// AggregateAlerts は filter に合うアラートを状態×重大度で数え、
// 求められれば日別・端末別の内訳も返す。filter の Limit / Offset は使わない。
//
// 条件は ListAlerts と同じ buildAlertWhere を通す。**一覧の total と、ここの
// total が同じ条件で一致すること**が、画面の数字を一覧で確かめられる前提。
func (s *AlertStore) AggregateAlerts(ctx context.Context, filter AlertFilter, opts AlertAggregateOptions) (*AlertAggregate, error) {
	where, args := buildAlertWhere(filter)
	out := &AlertAggregate{
		BySeverity: map[int]int{},
		ByStatus:   map[string]int{},
		Cells:      []AlertAggregateCell{},
	}

	rows, err := s.pool.Query(ctx, `
		SELECT al.status, COALESCE(al.severity, 0), COUNT(*)
		FROM alerts al
		`+where+`
		GROUP BY al.status, COALESCE(al.severity, 0)
		ORDER BY 1, 2`, args...)
	if err != nil {
		return nil, fmt.Errorf("aggregate alerts: %w", err)
	}
	for rows.Next() {
		var c AlertAggregateCell
		if err := rows.Scan(&c.Status, &c.Severity, &c.Count); err != nil {
			rows.Close()
			return nil, fmt.Errorf("aggregate alerts scan: %w", err)
		}
		out.Cells = append(out.Cells, c)
		out.Total += c.Count
		out.BySeverity[c.Severity] += c.Count
		out.ByStatus[c.Status] += c.Count
	}
	rows.Close()
	// 部分結果を完全な集計として返さない（scan_truncation_guard_test.go 参照）
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("aggregate alerts rows: %w", err)
	}

	if opts.ByDay {
		dayRows, err := s.pool.Query(ctx, `
			SELECT to_char(date_trunc('day', al.created_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD'),
			       COALESCE(al.severity, 0), COUNT(*)
			FROM alerts al
			`+where+`
			GROUP BY 1, 2
			ORDER BY 1, 2`, args...)
		if err != nil {
			return nil, fmt.Errorf("aggregate alerts by day: %w", err)
		}
		idx := map[string]int{}
		for dayRows.Next() {
			var day string
			var sev, n int
			if err := dayRows.Scan(&day, &sev, &n); err != nil {
				dayRows.Close()
				return nil, fmt.Errorf("aggregate alerts by day scan: %w", err)
			}
			i, ok := idx[day]
			if !ok {
				i = len(out.ByDay)
				idx[day] = i
				out.ByDay = append(out.ByDay, AlertAggregateDay{Day: day, BySeverity: map[int]int{}})
			}
			out.ByDay[i].Total += n
			out.ByDay[i].BySeverity[sev] += n
		}
		dayRows.Close()
		if err := dayRows.Err(); err != nil {
			return nil, fmt.Errorf("aggregate alerts by day rows: %w", err)
		}
		if out.ByDay == nil {
			out.ByDay = []AlertAggregateDay{}
		}
	}

	if opts.TopAgents > 0 {
		agentArgs := append(append([]interface{}{}, args...), opts.TopAgents)
		// buildAlertWhere は退役端末の述語を必ず置くので、where は空にならない。
		agentWhere := where + " AND al.agent_id IS NOT NULL"
		agentRows, err := s.pool.Query(ctx, `
			SELECT al.agent_id::text, COUNT(*)
			FROM alerts al
			`+agentWhere+`
			GROUP BY al.agent_id
			ORDER BY 2 DESC, 1
			LIMIT $`+fmt.Sprintf("%d", len(agentArgs)), agentArgs...)
		if err != nil {
			return nil, fmt.Errorf("aggregate alerts by agent: %w", err)
		}
		out.ByAgent = []AlertAggregateAgent{}
		for agentRows.Next() {
			var a AlertAggregateAgent
			if err := agentRows.Scan(&a.AgentID, &a.Count); err != nil {
				agentRows.Close()
				return nil, fmt.Errorf("aggregate alerts by agent scan: %w", err)
			}
			out.ByAgent = append(out.ByAgent, a)
		}
		agentRows.Close()
		if err := agentRows.Err(); err != nil {
			return nil, fmt.Errorf("aggregate alerts by agent rows: %w", err)
		}
	}
	return out, nil
}

// AlertAggregateMaxWindow は AggregateAlerts に渡せる期間の上限。
// ハンドラが強制する（store は渡された条件をそのまま数える）。日別の内訳は
// 1 日 1 行×重大度なので、これで 367 日ぶん（最大 3,670 行）に閉じる。
const AlertAggregateMaxWindow = 366 * 24 * time.Hour
