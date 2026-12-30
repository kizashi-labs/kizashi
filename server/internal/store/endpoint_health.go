package store

import (
	"context"
	"fmt"
	"time"
)

// ─── 端末ごとの健全性（リリース後の後退を見つけるための材料） ─────────────
//
// 2026-09-29 の 1.4.20 で後退が 2 件出て、**どちらもサーバの外形は正常**だった:
//
//   - RHEL 機はウォッチドッグが居ないまま更新の準備後に正常終了し、3 時間
//     テレメトリが途絶えた。
//   - Windows はファイル監視が全停止したが、**端末はオンラインのまま**だった
//     （RDCW が ERROR_NOACCESS で無言 return）。
//
// 材料は既にあった。events_hourly（migration 002 の連続集計、端末×種別×1 時間）
// は 1 時間ごとに埋まり続けていたのに、**Go のコードは 1 行も読んでいなかった**。
// fleet 全体の台数（edr_agents_offline）はあったが、端末の区別が無いので、
// **1 台が offline のまま残ると以後の停止が全部その 1 台に埋もれる**（実測:
// 1.4.20 で ENDPOINT-02 の agent_id が変わり、旧 ID が offline で残ったため、
// AgentOffline は RHEL 機の復旧後も鳴りっぱなしだった）。
//
// ここは材料を読むだけで、判定はしない。判定は Prometheus のルール
// （deploy/prometheus/rules/edr-alerts.yml の edr_endpoint_health）に置く。

const (
	// EndpointHealthWindow は「いま」として数える幅。1 時間だと、周期の長い
	// 種別（1 時間に数件のもの）が偶然 0 になる。
	EndpointHealthWindow = 3 * time.Hour

	// EndpointHealthLookbackDays は比較に使う過去の日数。
	EndpointHealthLookbackDays = 7

	// EndpointHealthMinBaselineDays に満たない基準は出さない。1〜2 日分の
	// 最小値は、その日の偶然をそのまま基準にしてしまう。
	EndpointHealthMinBaselineDays = 3
)

// EndpointHeartbeat はホスト 1 台分の最終受信。
//
// **単位は agent_id ではなくホスト名。** agent_id は更新で変わることがある
// （実測: 1.4.20 で WIN-ENDPOINT-02 が a5218e32 → 59c22d1f）。ID で数えると、
// 旧 ID は「落ちた端末」、新 ID は「比較相手の無い新しい端末」になり、
// **後退が 2 つの無害な顔に割れる。**
type EndpointHeartbeat struct {
	Host     string
	OSType   string
	Version  string
	Watchdog bool // ウォッチドッグの状態報告が一度でもあるか（migration 475）
	LastSeen time.Time
}

// EndpointEventVolume はホスト×イベント種別 1 組分の件数。
type EndpointEventVolume struct {
	Host      string
	EventType string
	// Recent は [WindowEnd-EndpointHealthWindow, WindowEnd) の件数。
	Recent int64
	// BaselineMin は過去 EndpointHealthLookbackDays 日の同じ時間帯の件数の
	// **最小値**。「どの日も少なくともこれだけはあった」という意味になる。
	//
	// 中央値にしなかったのは実測で誤検知が多すぎたから（検証EC2、9 日分を
	// 1 時間刻みで判定式に通した: 中央値は 64 時点、最小値は 1 時点。真陽性の
	// 1.4.20 の file 停止 2 台はどちらも拾う）。auth や Linux の image_load は
	// 人やビルドの活動で増減し、ある日だけ多い日が中央値を押し上げていた。
	//
	// 最小値は後退が 1 日続くとその日を取り込んで 0 に落ちる。黙って解けない
	// ように、ルール側で max_over_time(...[3d]) を取り、**リリース前の基準を
	// Prometheus に覚えさせる**。
	//
	// **そのホストが 1 件でもイベントを送っていた日だけ**で取る —— 端末ごと
	// 止まっていた日を 0 として混ぜると、基準が 0 になって何も比べられない。
	BaselineMin  int64
	BaselineDays int
}

// EndpointHealth は 1 回分の材料。
type EndpointHealth struct {
	// WindowEnd は events_hourly に**実体化済みの**最新の時間帯の終わり。
	// events_hourly は materialized_only（検証EC2 で実測）で、1 時間ごとの
	// refresh が 1 時間遅れまでしか埋めない。now() を基準にすると、まだ
	// 埋まっていない時間を「0 件」と読んでしまう。
	//
	// ゼロ値なら、直近 3 日に 1 件も集計が無い（材料が無い）。そのときは
	// Volumes も空。
	WindowEnd  time.Time
	Heartbeats []EndpointHeartbeat
	Volumes    []EndpointEventVolume
}

// EndpointHealth は端末ごとの最終受信と、種別ごとの件数を今と過去で返す。
//
// 退役（inactive）・削除（deleted）の行と、WatchdogStaleAfter より長く連絡の
// 無いホストは含めない。永久に鳴り続けるアラートは、やがて誰も読まなくなる。
func (s *AgentStore) EndpointHealth(ctx context.Context) (*EndpointHealth, error) {
	out := &EndpointHealth{}
	stale := WatchdogStaleAfter.String()

	rows, err := s.pool.Query(ctx, `
		SELECT lower(hostname),
		       (array_agg(COALESCE(os_type, '') ORDER BY last_seen DESC))[1],
		       (array_agg(COALESCE(agent_version, '') ORDER BY last_seen DESC))[1],
		       (array_agg(watchdog_status_at IS NOT NULL ORDER BY last_seen DESC))[1],
		       max(last_seen)
		  FROM agents
		 WHERE status NOT IN ('inactive', 'deleted')
		   AND last_seen IS NOT NULL
		 GROUP BY lower(hostname)
		HAVING max(last_seen) > NOW() - $1::interval
		 ORDER BY 1`, stale)
	if err != nil {
		return nil, fmt.Errorf("端末の最終受信: %w", err)
	}
	for rows.Next() {
		var h EndpointHeartbeat
		if err := rows.Scan(&h.Host, &h.OSType, &h.Version, &h.Watchdog, &h.LastSeen); err != nil {
			rows.Close()
			return nil, fmt.Errorf("端末の最終受信の読み取り: %w", err)
		}
		out.Heartbeats = append(out.Heartbeats, h)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("端末の最終受信の走査: %w", err)
	}

	// bucket < NOW() は時計の進んだ端末のため。未来の bucket を基準にすると
	// 窓が未来へずれ、全端末の全種別が 0 件に見える。
	var last *time.Time
	if err := s.pool.QueryRow(ctx, `
		SELECT max(bucket) FROM events_hourly
		 WHERE bucket > NOW() - INTERVAL '3 days' AND bucket < NOW()`).Scan(&last); err != nil {
		return nil, fmt.Errorf("events_hourly の最新の時間帯: %w", err)
	}
	if last == nil {
		return out, nil
	}
	out.WindowEnd = last.Add(time.Hour)

	// 過去の行（deleted を含む）も同じホストの履歴として数える。ID が
	// 変わった端末の「前の版」の件数は、旧 ID の行にしか無い。
	rows, err = s.pool.Query(ctx, `
		WITH live AS (
			SELECT lower(hostname) AS host
			  FROM agents
			 WHERE status NOT IN ('inactive', 'deleted')
			   AND last_seen > NOW() - $4::interval
			 GROUP BY 1
		), ids AS (
			SELECT a.id, l.host FROM agents a JOIN live l ON l.host = lower(a.hostname)
		), win AS (
			SELECT d,
			       $1::timestamptz - make_interval(days => d) - $2::interval AS lo,
			       $1::timestamptz - make_interval(days => d)                AS hi
			  FROM generate_series(0, $3::int) AS d
		), counts AS (
			SELECT i.host, e.event_type, w.d, SUM(e.event_count)::bigint AS n
			  FROM events_hourly e
			  JOIN ids i ON i.id = e.agent_id
			  JOIN win w ON e.bucket >= w.lo AND e.bucket < w.hi
			 WHERE e.bucket >= $1::timestamptz - make_interval(days => $3::int) - $2::interval
			   AND e.bucket <  $1::timestamptz
			 GROUP BY 1, 2, 3
		), up AS (
			-- そのホストが何か 1 件でも送っていた過去の日。
			SELECT DISTINCT host, d FROM counts WHERE d > 0
		), pairs AS (
			SELECT DISTINCT host, event_type FROM counts
		), grid AS (
			SELECT p.host, p.event_type, u.d, COALESCE(c.n, 0) AS n
			  FROM pairs p
			  JOIN up u ON u.host = p.host
			  LEFT JOIN counts c
			         ON c.host = p.host AND c.event_type = p.event_type AND c.d = u.d
		), base AS (
			SELECT host, event_type,
			       MIN(n) AS lowest,
			       COUNT(*) AS days
			  FROM grid
			 GROUP BY 1, 2
		)
		SELECT p.host, p.event_type,
		       COALESCE(cur.n, 0), COALESCE(b.lowest, 0), COALESCE(b.days, 0)
		  FROM pairs p
		  LEFT JOIN base b   ON b.host = p.host AND b.event_type = p.event_type
		  LEFT JOIN counts cur
		         ON cur.host = p.host AND cur.event_type = p.event_type AND cur.d = 0
		 ORDER BY 1, 2`,
		out.WindowEnd, EndpointHealthWindow.String(), EndpointHealthLookbackDays, stale)
	if err != nil {
		return nil, fmt.Errorf("種別ごとの件数: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var v EndpointEventVolume
		if err := rows.Scan(&v.Host, &v.EventType, &v.Recent, &v.BaselineMin, &v.BaselineDays); err != nil {
			return nil, fmt.Errorf("種別ごとの件数の読み取り: %w", err)
		}
		out.Volumes = append(out.Volumes, v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("種別ごとの件数の走査: %w", err)
	}
	return out, nil
}
