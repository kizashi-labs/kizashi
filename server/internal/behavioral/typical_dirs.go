package behavioral

import (
	"context"
	"fmt"
	"time"
)

// ─── 典型ディレクトリを事前集計から数える（台帳 P4-40 の続き、migration 593） ──
//
// 591・592 の後、ベースライン再構築の残りの時間はほぼこの文だった（平均 52.7 s。
// 30 日ぶんの file イベントを読む）。窓の割り方は events_hourly と同じ
// （hourly_split.go の makeHourlySplit）で、透かしだけを events_file_dir_hourly から取る。

// dirWatermark — events_file_dir_hourly の実体化の端。
// 表全体で取る理由は hourlyWatermark と同じ。
func (e *Engine) dirWatermark(ctx context.Context) (watermark, oldest *time.Time, err error) {
	err = e.pool.QueryRow(ctx, `
		/* behavioral: events_file_dir_hourly の実体化の端 */
		SELECT max(bucket) + INTERVAL '1 hour', min(bucket) FROM events_file_dir_hourly`,
	).Scan(&watermark, &oldest)
	return watermark, oldest, err
}

// planDirs は buildTypicalDirs の窓の割り方を決める。
//
// ★**透かしを読めなければ失敗として返す**（planHourly と同じ）。透かしが無い・
// 古いとき（migration 593 の直後を含む）は今までどおり events だけで読む。
func (e *Engine) planDirs(ctx context.Context, now, windowStart time.Time) (hourlySplit, error) {
	wm, oldest, err := e.dirWatermark(ctx)
	if err != nil {
		return hourlySplit{}, fmt.Errorf("events_file_dir_hourly の端を読めませんでした: %w", err)
	}
	return makeHourlySplit(wm, oldest, now, windowStart), nil
}

// typicalDirsSQL — $1=agent_id、引数は hourlyArgs のとおり。上位 20 件を返す。
//
// ★**ディレクトリを切り出す式は migration 593 の CAGG と同じにする。** ずれると
// 3 分割した答えが events だけの答えと変わる（試験は両方を数えて比べる）。
// 空のディレクトリは外側で外す（CAGG には残す。外す場所を 1 か所にする）。
//
// ★SELECT は 1 つずつ書き下す・useCAGG=false のときは CAGG を 1 文字も書かない・
// CAGG はテナントで絞る。理由は typicalDestsSQL と同じ。
func typicalDirsSQL(s hourlySplit) string {
	if !s.useCAGG {
		return `
		SELECT dir FROM (
			SELECT regexp_replace(raw_data->>'path', '[^/\\]*$', '') AS dir,
			       COUNT(*)::bigint                                   AS cnt
			FROM events
			WHERE agent_id = $1::uuid
			  AND event_type = 'file'
			  AND time >= $2
			  AND raw_data->>'path' IS NOT NULL
			GROUP BY 1
		) d
		WHERE btrim(dir) <> ''
		ORDER BY cnt DESC, dir
		LIMIT 20`
	}
	return `
		SELECT dir FROM (
			SELECT dir, SUM(n)::bigint AS cnt FROM (
				SELECT regexp_replace(raw_data->>'path', '[^/\\]*$', '') AS dir,
				       COUNT(*)::bigint                                   AS n
				FROM events
				WHERE agent_id = $1::uuid
				  AND event_type = 'file'
				  AND time >= $2 AND time < $3
				  AND raw_data->>'path' IS NOT NULL
				GROUP BY 1
				UNION ALL
				SELECT dir, SUM(n)::bigint
				FROM events_file_dir_hourly
				WHERE agent_id = $1::uuid AND bucket >= $3 AND bucket < $4
				  AND (tenant_id::text = current_setting('app.tenant_id', TRUE)
				       OR current_setting('app.tenant_id', TRUE) = 'system')
				GROUP BY 1
				UNION ALL
				SELECT regexp_replace(raw_data->>'path', '[^/\\]*$', ''),
				       COUNT(*)::bigint
				FROM events
				WHERE agent_id = $1::uuid
				  AND event_type = 'file'
				  AND time >= $4
				  AND raw_data->>'path' IS NOT NULL
				GROUP BY 1
			) u
			GROUP BY dir
		) d
		WHERE btrim(dir) <> ''
		ORDER BY cnt DESC, dir
		LIMIT 20`
}
