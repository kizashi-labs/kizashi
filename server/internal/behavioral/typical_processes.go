package behavioral

import (
	"context"
	"fmt"
	"math"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// typicalProcessLimit は「典型的」と見なす上位プロセス数。
const typicalProcessLimit = 50

// ProcessCount は 1 プロセスの実行回数。
type ProcessCount struct {
	Name  string
	Count int64
}

// topProcesses はその端末で最もよく動いたプロセスを返します。
//
// ★**この関数ができる前、同じものを 2 か所が別々に数えていました。**
// 画面に出るベースライン（api の BaselineRebuilder → enrich.go）と、
// 検知が使うベースライン（detection の BuildBaseline → baseline.go）です。
// クエリはほぼ同じ形でしたが、**片方にしか無い絞り込みがありました**:
//
//   - 検知側は Linux のカーネルスレッド（kworker/*, ksoftirqd/* …）を
//     除いていた。動的な連番が付くので上位 50 を埋め尽くし、実際の
//     ユーザ空間プロセスを押し出してしまうため
//   - **画面側は除いていなかった。** 同じ端末なのに、画面には kworker が
//     並び、検知は別の 50 個を見ている
//
// 「画面で見えているもの」と「検知が使っているもの」が違うと、誤検知を
// 調べようとした人が**存在しないベースラインを根拠に考える**ことになります。
//
// 単位はここでは付けません。画面は全体に対する割合を、検知は 1 時間あたりの
// 回数を使うので、**同じ母集団から各々が導きます。**
func topProcesses(ctx context.Context, pool *pgxpool.Pool, agentID string, since time.Time) ([]ProcessCount, error) {
	split, err := planProcessNames(ctx, pool, time.Now(), since)
	if err != nil {
		return nil, err
	}
	rows, err := pool.Query(ctx, topProcessesSQL(split),
		append(hourlyArgs(agentID, split), typicalProcessLimit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ProcessCount
	for rows.Next() {
		var pc ProcessCount
		if err := rows.Scan(&pc.Name, &pc.Count); err != nil {
			continue
		}
		if pc.Name == "" || isLinuxKernelThread(pc.Name) {
			continue
		}
		out = append(out, pc)
	}
	// 部分結果を完全な一覧として返さない（scan_truncation_guard_test.go 参照）
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// processFrequencies は実行回数を「全体に対する割合(%)」に直します。画面用。
func processFrequencies(counts []ProcessCount) []ProcessEntry {
	var total int64
	for _, c := range counts {
		total += c.Count
	}
	if total == 0 {
		return []ProcessEntry{}
	}
	entries := make([]ProcessEntry, 0, len(counts))
	for _, c := range counts {
		freq := float64(c.Count) / float64(total) * 100
		entries = append(entries, ProcessEntry{
			Name:      c.Name,
			Frequency: math.Round(freq*10) / 10,
			IsRare:    freq < 5,
		})
	}
	return entries
}

// processRates は実行回数を「1 時間あたりの回数」に直します。検知用。
func processRates(counts []ProcessCount, lookbackDays int) map[string]float64 {
	out := make(map[string]float64, len(counts))
	if lookbackDays <= 0 {
		return out
	}
	totalHours := float64(lookbackDays) * 24
	for _, c := range counts {
		out[c.Name] = float64(c.Count) / totalHours
	}
	return out
}

// ─── 事前集計から数える（台帳 P4-40 の続き、migration 591） ─────────────
//
// 以前は 30 日ぶんの process イベントを毎回全部読んでいた。検証 EC2 で
// 1 回平均 70 秒（api）と 47 秒（detection）、いちばん多い端末を単独で
// 測ると 390 秒・read 80 万ブロック。窓の割り方は events_hourly と同じ
// （hourly_split.go の makeHourlySplit）で、透かしだけを
// events_process_name_hourly から取る。

// processNameWatermark — events_process_name_hourly の実体化の端。
// 表全体で取る理由は hourlyWatermark と同じ。
func processNameWatermark(ctx context.Context, pool *pgxpool.Pool) (watermark, oldest *time.Time, err error) {
	err = pool.QueryRow(ctx, `
		/* behavioral: events_process_name_hourly の実体化の端 */
		SELECT max(bucket) + INTERVAL '1 hour', min(bucket) FROM events_process_name_hourly`,
	).Scan(&watermark, &oldest)
	return watermark, oldest, err
}

// planProcessNames は topProcesses の窓の割り方を決める。
//
// ★**透かしを読めなければ失敗として返す**（planHourly と同じ。値に変えると
// 「読めなかった」と「遅い割り方を選んだ」が区別できない）。透かしが無い・
// 古いとき（migration 591 の直後で、まだ実体化されていないときを含む）は
// 今までどおり events だけで読む。
func planProcessNames(ctx context.Context, pool *pgxpool.Pool, now, windowStart time.Time) (hourlySplit, error) {
	wm, oldest, err := processNameWatermark(ctx, pool)
	if err != nil {
		return hourlySplit{}, fmt.Errorf("events_process_name_hourly の端を読めませんでした: %w", err)
	}
	return makeHourlySplit(wm, oldest, now, windowStart), nil
}

// topProcessesSQL — $1=agent_id、引数は hourlyArgs の後ろに件数の上限。
//
// ★**useCAGG=false のときは CAGG を 1 文字も書かない**（activityTotalsSQL と
// 同じ理由。範囲が空でも PostgreSQL は関係を解決して権限を見る）。
//
// ★**CAGG はテナントで絞る。** events は 469 の RLS ビューで、名乗った
// テナントの行しか見えない。CAGG は events_raw から作るので、同じ条件を
// ここで書く（tenant_id は CAGG 側で COALESCE 済み）。
//
// 同数のときは名前順にする。以前は順序が決まっておらず、上位 50 件の境目で
// 同数のプロセスが入れ替わり得た（分割の仕方で答えが揺れないようにする）。
func topProcessesSQL(s hourlySplit) string {
	if !s.useCAGG {
		return `
		SELECT raw_data->>'process_name' AS pname,
		       COUNT(*)                  AS cnt
		FROM events
		WHERE agent_id = $1::uuid
		  AND event_type = 'process'
		  AND time >= $2
		  AND raw_data->>'process_name' IS NOT NULL
		GROUP BY pname
		ORDER BY cnt DESC, pname
		LIMIT $3`
	}
	return `
		SELECT pname, SUM(n)::bigint AS cnt FROM (
			SELECT raw_data->>'process_name' AS pname, COUNT(*)::bigint AS n
			FROM events
			WHERE agent_id = $1::uuid AND event_type = 'process'
			  AND time >= $2 AND time < $3
			  AND raw_data->>'process_name' IS NOT NULL
			GROUP BY 1
			UNION ALL
			SELECT process_name, SUM(n)::bigint
			FROM events_process_name_hourly
			WHERE agent_id = $1::uuid AND bucket >= $3 AND bucket < $4
			  AND process_name IS NOT NULL
			  AND (tenant_id::text = current_setting('app.tenant_id', TRUE)
			       OR current_setting('app.tenant_id', TRUE) = 'system')
			GROUP BY 1
			UNION ALL
			SELECT raw_data->>'process_name', COUNT(*)::bigint
			FROM events
			WHERE agent_id = $1::uuid AND event_type = 'process'
			  AND time >= $4
			  AND raw_data->>'process_name' IS NOT NULL
			GROUP BY 1
		) u
		GROUP BY pname
		ORDER BY cnt DESC, pname
		LIMIT $5`
}
