package behavioral

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/edr-platform/server/internal/store"
)

const (
	// deviationWindow は「最近の逸脱」として数える時間幅。
	// 行動ベースラインは今のふるまいを見るための画面なので、更新が止まった
	// 端末は逸脱ゼロに落ちて「更新停止」として扱われます (store 側で判定)。
	deviationWindow = 24 * time.Hour

	// deviationDisplayLimit は画面に並べる逸脱の件数。件数の集計 (total) とは
	// 別物です。
	deviationDisplayLimit = 20
)

// ProcessEntry は typical_processes の1エントリ。
type ProcessEntry struct {
	Name      string  `json:"name"`
	Frequency float64 `json:"frequency"`
	IsRare    bool    `json:"is_rare"`
}

// NetworkDest は typical_destinations の1エントリ。
//
// ★**量（MB）ではなく接続数です。** 端末は通信量を送っていません
// （events の network の bytes_sent / bytes_recv は全件 0。検証 EC2、
// 2026-12-08）。以前の `volume_mb` は書き手の無い `network_connections`
// から作っていたので、常に空でした（台帳 P3-7）。
type NetworkDest struct {
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Protocol    string `json:"protocol"`
	Connections int64  `json:"connections"`
}

// Deviation は recent_deviations の1エントリ。
type Deviation struct {
	ID          string `json:"id"`
	Category    string `json:"category"`
	Description string `json:"description"`
	Severity    string `json:"severity"`
	DetectedAt  string `json:"detected_at"`
}

// BuildEnrichedBaseline クエリを使って agent_id に対応するリッチなベースラインを構築する。
func (e *Engine) BuildEnrichedBaseline(
	ctx context.Context,
	agentID string,
	lookbackDays int,
	exclusionRules json.RawMessage,
) (*store.EndpointBaseline, error) {
	if lookbackDays <= 0 {
		lookbackDays = 30
	}

	now := time.Now()
	since := now.AddDate(0, 0, -lookbackDays)

	// ─── データポイント数と、イベントのあった日数 ───────────────────
	// events_hourly ＋ 端数・尻尾だけ events（hourly_split.go。台帳 P4-40）。
	dataPoints, activeDays, err := e.enrichedActivity(ctx, agentID, now, since, lookbackDays)
	if err != nil {
		// 日数が分からないまま量だけで信頼度を出すと、1 日ぶんのベースラインが
		// 「確立済み」として保存され、以後その土台で逸脱を判定します。
		return nil, err
	}

	// ─── アクティビティヒートマップ (7日 × 24時間) ─────────────────
	activeHours, err := buildHeatmap(ctx, e, agentID, now)
	if err != nil {
		// すぐ下の2本と同じ理由です。空のヒートマップは「その端末は
		// いつも静か」と読まれ、いつもと違う時間帯の活動を見つけるための
		// 図が、平坦であることを根拠にしてしまいます。
		return nil, fmt.Errorf("活動時間帯 を取得できませんでした: %w", err)
	}

	// ─── 典型的プロセス (top 50) ──────────────────────────────────
	typicalProcesses, err := buildTypicalProcesses(ctx, e, agentID, since)
	if err != nil {
		// 空のベースラインは「その端末には特徴が無い」と読まれ、
		// 以後の逸脱判定の土台になります。取れなかったことを伝えます。
		return nil, fmt.Errorf("典型的なプロセス を取得できませんでした: %w", err)
	}

	// ─── 典型的ネットワーク宛先 (top 30) ─────────────────────────
	typicalDests, err := buildTypicalDests(ctx, e, agentID, since)
	if err != nil {
		// 空のベースラインは「その端末には特徴が無い」と読まれ、
		// 以後の逸脱判定の土台になります。取れなかったことを伝えます。
		return nil, fmt.Errorf("典型的な通信先 を取得できませんでした: %w", err)
	}

	// ─── 典型的ディレクトリ (top 20) ────────────────────────────
	typicalDirs, err := buildTypicalDirs(ctx, e, agentID, since)
	if err != nil {
		// 空のベースラインは「その端末には特徴が無い」と読まれ、
		// 以後の逸脱判定の土台になります。取れなかったことを伝えます。
		return nil, fmt.Errorf("典型的なディレクトリ を取得できませんでした: %w", err)
	}

	// ─── 最近の逸脱 ───────────────────────────────────────────────
	recentDevs, deviationTotal, err := buildRecentDeviations(ctx, e, agentID)
	if err != nil {
		// 空のベースラインは「その端末には特徴が無い」と読まれ、
		// 以後の逸脱判定の土台になります。取れなかったことを伝えます。
		return nil, fmt.Errorf("最近の逸脱 を取得できませんでした: %w", err)
	}

	// ─── 信頼スコアとステータス ───────────────────────────────────
	// イベント数だけでは決めません。学習期間のうち何日ぶんを見たかも一緒に
	// 見ます（BaselineConfidence のコメント参照）。
	confidenceScore := BaselineConfidence(dataPoints, activeDays, lookbackDays)

	// 画面に並べるのは新しい方から deviationDisplayLimit 件だけですが、件数は
	// 窓の中の実数を使います。len(recentDevs) を件数にすると LIMIT が天井に
	// なり、100 件の端末も 4 万件の端末も同じ「20」と表示されます
	// (検証EC2 2026-09-07 実測: 3 台が揃って 20)。
	anomalyCount := deviationTotal

	var status string
	switch {
	case confidenceScore < 20:
		status = "insufficient_data"
	case confidenceScore < enrichedEstablishedMin:
		status = "learning"
	case anomalyCount > 3:
		status = "anomalous"
	default:
		status = "established"
	}

	// ─── JSON変換 ─────────────────────────────────────────────────
	hoursJSON, _ := json.Marshal(activeHours)
	procsJSON, _ := json.Marshal(typicalProcesses)
	destsJSON, _ := json.Marshal(typicalDests)
	dirsJSON, _ := json.Marshal(typicalDirs)
	devsJSON, _ := json.Marshal(recentDevs)

	if exclusionRules == nil {
		exclusionRules = json.RawMessage("[]")
	}

	return &store.EndpointBaseline{
		ID:                  agentID,
		BaselineStatus:      status,
		LearningStarted:     since.Format(time.RFC3339),
		DataPointsCollected: dataPoints,
		LastUpdated:         now.Format(time.RFC3339),
		AnomalyCount:        anomalyCount,
		ConfidenceScore:     confidenceScore,
		ActiveHours:         json.RawMessage(hoursJSON),
		TypicalProcesses:    json.RawMessage(procsJSON),
		TypicalDestinations: json.RawMessage(destsJSON),
		TypicalDirectories:  json.RawMessage(dirsJSON),
		RecentDeviations:    json.RawMessage(devsJSON),
		ExclusionRules:      exclusionRules,
	}, nil
}

// buildHeatmap は直近7日間のイベントを (曜日 × 時間) でカウントし 0-100 に正規化した配列を返す。
func buildHeatmap(ctx context.Context, e *Engine, agentID string, now time.Time) ([7][24]int, error) {
	var matrix [7][24]int

	// 件数と同じく events_hourly ＋ 端数・尻尾だけ events（hourly_split.go）。
	split, err := e.planHourly(ctx, now, now.AddDate(0, 0, -7))
	if err != nil {
		return matrix, err
	}
	rows, err := e.pool.Query(ctx, heatmapSQL(split), hourlyArgs(agentID, split)...)
	if err != nil {
		return matrix, err
	}
	defer rows.Close()

	var maxVal int
	for rows.Next() {
		var dow, hr, cnt int
		if err := rows.Scan(&dow, &hr, &cnt); err != nil {
			continue
		}
		if dow >= 0 && dow < 7 && hr >= 0 && hr < 24 {
			matrix[dow][hr] = cnt
			if cnt > maxVal {
				maxVal = cnt
			}
		}
	}
	if err := rows.Err(); err != nil {
		// 読めなかった時間帯は「活動なし」になります。そこでの活動が
		// 以後ずっと異常として扱われるので、途中までの図は返しません。
		return matrix, err
	}

	// 0-100 に正規化
	if maxVal > 0 {
		for d := range matrix {
			for h := range matrix[d] {
				matrix[d][h] = int(float64(matrix[d][h]) / float64(maxVal) * 100)
			}
		}
	}
	return matrix, nil
}

// buildTypicalProcesses は上位プロセスを頻度付きで返す。
//
// 数えるところは topProcesses に寄せてあります。**以前はここが独自に
// 数えていて、検知側にあるカーネルスレッド除外が抜けていました** ——
// 同じ端末なのに、画面には kworker が並び、検知は別の 50 個を見ている
// 状態でした。
func buildTypicalProcesses(ctx context.Context, e *Engine, agentID string, since time.Time) ([]ProcessEntry, error) {
	counts, err := topProcesses(ctx, e.pool, agentID, since)
	if err != nil {
		return nil, err
	}
	return processFrequencies(counts), nil
}

// buildTypicalDests は接続数の多い上位30ネットワーク宛先を返す。
//
// 材料は events の network（端末が送る接続 1 件 = 1 行）。宛先が分からない
// 接続（`::`・空・0.0.0.0・ポート 0。Linux の 1 台では 53%）は外す ——
// 入れると `:::0` が「一番よく使う宛先」になる。
func buildTypicalDests(ctx context.Context, e *Engine, agentID string, since time.Time) ([]NetworkDest, error) {
	split, err := e.planDests(ctx, time.Now(), since)
	if err != nil {
		return nil, err
	}
	rows, err := e.pool.Query(ctx, typicalDestsSQL(split), hourlyArgs(agentID, split)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var entries []NetworkDest
	for rows.Next() {
		var d NetworkDest
		var port string
		if err := rows.Scan(&d.Host, &port, &d.Protocol, &d.Connections); err != nil {
			continue
		}
		d.Port, _ = strconv.Atoi(port)
		entries = append(entries, d)
	}
	// 部分結果を完全な一覧として返さない（scan_truncation_guard_test.go 参照）
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return entries, nil
}

// buildTypicalDirs は、ファイル操作の多かったディレクトリの上位 20 件を返す。
//
// ★**2026-12-10 まで、これは「上位 20」ではなかった。** `SELECT DISTINCT dir …
// ORDER BY dir LIMIT 20` で、**名前順の先頭 20 件**を返していた（回数を数えて
// いなかった）。検証 EC2 の実データ（30 日）では、Windows の 2 台は 20 件とも
// `C:\ProgramData\Amazon\…` の名前順の並びで、20 件が覆うファイル操作は全体の
// 17〜20%。回数順にすると 83〜89% を覆う。Ubuntu の 1 台は `/` `/bin/` `/etc/…` が
// 並び 1.2%（回数順で 21%）。その端末がよく触る場所とは関係が無かった。
// 利用者の判断（2026-12-10）で、回数の多い上位 20 件を返すように変えた
// （台帳 P4-40 の追記）。読むのは画面（endpoints/behavioral-baseline）だけで、
// 検知の判定には使われていない。
//
// 同数のときは名前順。空のディレクトリ（パスにディレクトリ部分が無い）は
// 枠を取らないよう SQL で外す（以前は Go で外していたので、20 件に満たない
// ことがあった）。
func buildTypicalDirs(ctx context.Context, e *Engine, agentID string, since time.Time) ([]string, error) {
	// 30 日ぶんの file イベントを毎回読まないよう、事前集計（migration 593）で
	// 窓を 3 つに割る（typical_dirs.go）。
	split, err := e.planDirs(ctx, time.Now(), since)
	if err != nil {
		return nil, err
	}
	rows, err := e.pool.Query(ctx, typicalDirsSQL(split), hourlyArgs(agentID, split)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var dirs []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			continue
		}
		if strings.TrimSpace(d) != "" {
			dirs = append(dirs, d)
		}
	}
	// 部分結果を完全な一覧として返さない（scan_truncation_guard_test.go 参照）
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return dirs, nil
}

// buildRecentDeviations は anomaly_scores テーブルから最近の逸脱を返す。
// 返り値の2つ目は窓の中の総数で、表示用のリストは deviationDisplayLimit 件で
// 打ち切ります。
//
// 窓と抑制で二重に絞ります:
//   - 時間窓が無いと、2 か月前に止まった端末が今日も赤いまま残ります
//     (検証EC2 実測: 最終スコアが 7/12 の端末が 9/8 の画面で「異常検知」)。
//   - suppressed の行は頻度異常検知器がアラートとして落とした分です。
//     同じものをここで拾うと、アラート一覧より画面のほうが騒がしくなります。
func buildRecentDeviations(ctx context.Context, e *Engine, agentID string) ([]Deviation, int, error) {
	since := time.Now().Add(-deviationWindow)

	var total int
	if err := e.pool.QueryRow(ctx, `
		SELECT COUNT(*)
		FROM anomaly_scores
		WHERE agent_id = $1::uuid
		  AND detected_at >= $2
		  AND NOT suppressed
	`, agentID, since).Scan(&total); err != nil {
		return nil, 0, err
	}

	rows, err := e.pool.Query(ctx, `
		SELECT id::text, process_name, z_score, detected_at
		FROM anomaly_scores
		WHERE agent_id = $1::uuid
		  AND detected_at >= $2
		  AND NOT suppressed
		ORDER BY detected_at DESC
		LIMIT $3
	`, agentID, since, deviationDisplayLimit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var devs []Deviation
	for rows.Next() {
		var id, processName string
		var zScore float64
		var detectedAt time.Time
		if err := rows.Scan(&id, &processName, &zScore, &detectedAt); err != nil {
			continue
		}
		devs = append(devs, Deviation{
			ID:          id,
			Category:    "Process",
			Description: fmt.Sprintf("異常プロセス検知: %s (z=%.2f)", processName, zScore),
			Severity:    zScoreToSeverity(zScore),
			DetectedAt:  detectedAt.Format(time.RFC3339),
		})
	}
	// 部分結果を完全な一覧として返さない（scan_truncation_guard_test.go 参照）
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return devs, total, nil
}

func zScoreToSeverity(z float64) string {
	switch {
	case z >= 9:
		return "critical"
	case z >= 6:
		return "high"
	case z >= 4:
		return "medium"
	default:
		return "low"
	}
}
