package store

import (
	"context"
	"time"

	"github.com/edr-platform/server/internal/agentstatus"
	"github.com/edr-platform/server/internal/alertstatus"
)

// AgentGeneration is one earlier row of the same physical host.
//
// **何のために在るか。** 再インストールで端末は別の ID になる（台帳 P4-36）。
// 読む側は退役端末を除くので（#2040・#2059）、割れた古い行のアラートは
// **どの画面にも出ない**。実測 (2026-11-23、検証 EC2): 退役 6 行が抱える
// 「誰にも見えない open」が 9,674 件。そのうち 97% が 1 台の Windows 機の 2 行。
//
// ★**ここは行を統合しない。** 同じ指紋の行を**並べて見せる**だけで、
// `alerts.agent_id` は 1 行も書き換えない（不可逆な付け替えを避ける）。
type AgentGeneration struct {
	ID         string     `json:"id"`
	Hostname   string     `json:"hostname"`
	Status     string     `json:"status"`
	EnrolledAt time.Time  `json:"enrolled_at"`
	LastSeen   *time.Time `json:"last_seen,omitempty"`
	// Retired は「読む側から外れている」かどうか（deleted / inactive）。
	// この行のアラートは画面・通知・自動応答のどこにも出ない
	// （`agentstatus.GoneSQL`。offline は含まない —— 応答が無いだけで読む対象）。
	Retired bool `json:"retired"`
	// AlertCount / OpenCount はこの世代が抱えるアラート。**Retired な行の
	// OpenCount は「誰にも見えない未対応」である** —— それを出すのがこの口の目的。
	AlertCount int64 `json:"alert_count"`
	OpenCount  int64 `json:"open_count"`
}

// PriorGenerations returns the other agents rows that share this agent's machine
// fingerprint, newest first.
//
// ★**指紋が無ければ空を返す（誤りではない）。** 指紋を送らない旧版の端末と、
// machine id を読めない端末は NULL のままで、それが通常の状態である。
// ★**NULL 同士を同じ物と見なさない。** `machine_id IS NOT NULL` を両側に置く ——
// 置かないと、指紋の無い端末すべてが「同じ物理ホスト」として並ぶ。
//
// ★**指紋は一意ではない。** クローンした AMI では一致するので、ここで返る行は
// 「同じ物理ホストらしい候補」である。だから hostname と時刻を一緒に返して、
// **人が見て判断できる**ようにしている（機械で統合しない理由は migration 565）。
func (s *AgentStore) PriorGenerations(ctx context.Context, agentID string) ([]AgentGeneration, error) {
	rows, err := s.pool.Query(ctx, `
		WITH me AS (
			SELECT machine_id, tenant_id FROM agents WHERE id = $1::uuid
		)
		SELECT a.id::text, a.hostname, a.status, a.enrolled_at, a.last_seen,
		       (a.status IN (`+agentstatus.GoneSQL+`)) AS retired,
		       (SELECT COUNT(*) FROM alerts al WHERE al.agent_id = a.id),
		       (SELECT COUNT(*) FROM alerts al WHERE al.agent_id = a.id
		          AND al.status IN (`+alertstatus.ActiveSQL+`))
		  FROM agents a
		  JOIN me ON me.machine_id IS NOT NULL
		         AND a.machine_id = me.machine_id
		         AND a.tenant_id  = me.tenant_id
		 WHERE a.id <> $1::uuid
		 ORDER BY a.enrolled_at DESC
		 LIMIT 50`, agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []AgentGeneration{}
	for rows.Next() {
		var g AgentGeneration
		if err := rows.Scan(&g.ID, &g.Hostname, &g.Status, &g.EnrolledAt,
			&g.LastSeen, &g.Retired, &g.AlertCount, &g.OpenCount); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	// **ここを落とさない。** 途中で読み取りが失敗しても rows.Next() は false を
	// 返すので、確かめないと「世代は無い」と答えてしまう（`rowserrcheck`）。
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
