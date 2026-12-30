package behavioral

import (
	"context"
	"fmt"
	"time"
)

// ─── 典型的な通信先を事前集計から数える（台帳 P4-40 の続き、migration 592） ──
//
// 以前は 30 日ぶんの network イベントを毎回全部読んで上位 30 件を返していた。
// いちばん多い端末を単独で測ると 124 秒・read 46 万ブロック。窓の割り方は
// events_hourly と同じ（hourly_split.go の makeHourlySplit）で、透かしだけを
// events_network_dest_hourly から取る。

// destWatermark — events_network_dest_hourly の実体化の端。
// 表全体で取る理由は hourlyWatermark と同じ。
func (e *Engine) destWatermark(ctx context.Context) (watermark, oldest *time.Time, err error) {
	err = e.pool.QueryRow(ctx, `
		/* behavioral: events_network_dest_hourly の実体化の端 */
		SELECT max(bucket) + INTERVAL '1 hour', min(bucket) FROM events_network_dest_hourly`,
	).Scan(&watermark, &oldest)
	return watermark, oldest, err
}

// planDests は buildTypicalDests の窓の割り方を決める。
//
// ★**透かしを読めなければ失敗として返す**（planHourly と同じ。値に変えると
// 「読めなかった」と「遅い割り方を選んだ」が区別できない）。透かしが無い・
// 古いとき（migration 592 の直後を含む）は今までどおり events だけで読む。
func (e *Engine) planDests(ctx context.Context, now, windowStart time.Time) (hourlySplit, error) {
	wm, oldest, err := e.destWatermark(ctx)
	if err != nil {
		return hourlySplit{}, fmt.Errorf("events_network_dest_hourly の端を読めませんでした: %w", err)
	}
	return makeHourlySplit(wm, oldest, now, windowStart), nil
}

// typicalDestsSQL — $1=agent_id、引数は hourlyArgs のとおり。
//
// ★**宛先が分からない接続を外す式とプロトコルの正規化は、migration 592 の
// CAGG と同じ式にする。** ずれると 3 分割した答えが events だけの答えと変わる
// （試験は両方を数えて比べる）。
//
// ★**SELECT は 1 つずつ書き下す（共通部分を定数にして連結しない）。**
// store の select_contract_test は SQL の文字列リテラルを 1 つずつスキーマに当てる
// ので、GROUP BY の無い断片を定数にすると「raw_data が GROUP BY に無い」で赤になる
// （#2396 の CI で実際に落ちた）。
//
// ★**useCAGG=false のときは CAGG を 1 文字も書かない**（activityTotalsSQL と同じ。
// 範囲が空でも PostgreSQL は関係を解決して権限を見る）。
// ★**CAGG はテナントで絞る**（469 のビューと同じ条件。CAGG は events_raw から作るので
// RLS が効かない。tenant_id は CAGG 側で COALESCE 済み）。
// 同数のときの順序（host の次に port・proto）も決めておく。以前は host までで、
// 同じ host・同数の組の並びが決まっていなかった。
func typicalDestsSQL(s hourlySplit) string {
	if !s.useCAGG {
		return `
		SELECT raw_data->>'dst_ip'                                      AS host,
		       raw_data->>'dst_port'                                    AS port,
		       upper(COALESCE(NULLIF(raw_data->>'protocol',''), 'TCP')) AS proto,
		       COUNT(*)::bigint                                         AS conns
		FROM events
		WHERE agent_id = $1::uuid
		  AND event_type = 'network'
		  AND time >= $2
		  AND COALESCE(raw_data->>'dst_ip','') NOT IN ('', '::', '0.0.0.0')
		  AND COALESCE(NULLIF(raw_data->>'dst_port',''),'0') <> '0'
		GROUP BY host, port, proto
		ORDER BY conns DESC, host, port, proto
		LIMIT 30`
	}
	return `
		SELECT host, port, proto, SUM(n)::bigint AS conns FROM (
			SELECT raw_data->>'dst_ip'                                      AS host,
			       raw_data->>'dst_port'                                    AS port,
			       upper(COALESCE(NULLIF(raw_data->>'protocol',''), 'TCP')) AS proto,
			       COUNT(*)::bigint                                         AS n
			FROM events
			WHERE agent_id = $1::uuid
			  AND event_type = 'network'
			  AND time >= $2 AND time < $3
			  AND COALESCE(raw_data->>'dst_ip','') NOT IN ('', '::', '0.0.0.0')
			  AND COALESCE(NULLIF(raw_data->>'dst_port',''),'0') <> '0'
			GROUP BY 1, 2, 3
			UNION ALL
			SELECT host, port, proto, SUM(n)::bigint
			FROM events_network_dest_hourly
			WHERE agent_id = $1::uuid AND bucket >= $3 AND bucket < $4
			  AND (tenant_id::text = current_setting('app.tenant_id', TRUE)
			       OR current_setting('app.tenant_id', TRUE) = 'system')
			GROUP BY 1, 2, 3
			UNION ALL
			SELECT raw_data->>'dst_ip',
			       raw_data->>'dst_port',
			       upper(COALESCE(NULLIF(raw_data->>'protocol',''), 'TCP')),
			       COUNT(*)::bigint
			FROM events
			WHERE agent_id = $1::uuid
			  AND event_type = 'network'
			  AND time >= $4
			  AND COALESCE(raw_data->>'dst_ip','') NOT IN ('', '::', '0.0.0.0')
			  AND COALESCE(NULLIF(raw_data->>'dst_port',''),'0') <> '0'
			GROUP BY 1, 2, 3
		) u
		GROUP BY host, port, proto
		ORDER BY conns DESC, host, port, proto
		LIMIT 30`
}
