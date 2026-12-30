package detection

import (
	"context"
	"fmt"
	"github.com/edr-platform/server/internal/metrics"
	"log/slog"
	"math"
	"sort"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/tick"
)

const (
	zScoreThreshold = 3.0 // これ以上でアラート生成
	baselineWindow  = 7   // ベースライン計算の日数
	minSampleCount  = 3   // 最低サンプル数 (これ未満はスキップ)

	// anomalyLowBaselineMinCount は「平均 1 回/時 未満」のプロセスに要求する
	// 実行回数の下限。
	//
	// calcZScore の分母には √平均 の下限が入りますが、平均が 1 未満だと
	// **下限が 1 に張り付き、z ≒ 実行回数そのもの**になります。結果、稀にしか
	// 動かないプロセスが 1 時間に 4 回動いただけで発報します。
	//
	// 検証EC2 の実測(7日間 2,026 件, 全アラートの71%)では、この群の中身は
	// update-motd-* / (sd-pam) / (sd-executor) / who / date —— すべて
	// **SSH ログインのたびに動くスクリプト**でした。運用者が数回ログインすると
	// 1 回の検知実行で 100 件近く出ます。
	//
	// 20 は実測から選んでいます: この群の 44% が実行回数 20 未満です。
	// 見逃す側(稀なプロセスの小規模バースト)は、専用の探索バースト検知器
	// (engine.go の [BEHAVIORAL] 探索コマンドの短時間バースト) が別途カバー
	// するので、純粋な頻度統計としてはここで切ってよいと判断しています。
	//
	// 抑制しても anomaly_scores への記録は続けます。**後から閾値を測り直せる
	// 生データを残さずに閾値を上げると、次に見直すとき根拠がありません。**
	anomalyLowBaselineMinCount = 20

	// anomalyMaxProcessesInDescription は 1 アラートの説明文に列挙する
	// プロセス数の上限。超えた分は「他 N 件」と件数を必ず書きます
	// (黙って切り詰めると「これで全部」と読まれます)。
	anomalyMaxProcessesInDescription = 10

	// anomalyMaxSeverity は頻度異常アラートの severity 上限。
	// z スコアをそのまま severity に写像すると、低分散ベースライン
	// (例: WmiPrvSE が数日間ほぼ一定の少数回) に対する良性の活動バースト
	// でも z が数十に発散し severity=10 になる。severity>=AUTO_ISOLATE_MIN_SEVERITY
	// だと頻度異常だけで端末を自動隔離し得るため危険。純粋な統計的頻度異常は
	// 情報提供レベルの弱い信号 (新規ソフト/初回起動/バースト) であり、
	// auto-isolate 閾値(既定9)より十分低い中程度に頭打ちさせる。
	anomalyMaxSeverity = 5

	// anomalyScoreZCeiling は z スコアを alerts.anomaly_score (0–1) へ写像する
	// ときの上限。
	//
	// alerts.anomaly_score は「0–1 の正規化スコア」という契約で、engine の
	// enrichAnomalyScore も UEBA リスク(0–100)を /100 して入れている。一方この
	// 検知器は生の z スコアをそのまま入れていたため、低分散ベースラインで z が
	// 数百に発散すると UI が `score * 100` を「%」として描画して 60786% のような
	// 値になっていた(検証EC2 2026-07-31 で実測)。
	//
	// z は zScoreThreshold(=3) 超で発報するので、3 を下限、10 を「振り切り」と
	// みなして [3, 10] を (0, 1] に写像する。生の z は description と
	// anomaly_scores テーブルに残るため、精度の高い値が失われることはない。
	anomalyScoreZCeiling = 10.0
)

// normalizeZScore は z スコアを alerts.anomaly_score の契約である 0–1 に写像する。
// zScoreThreshold 以下は 0、anomalyScoreZCeiling 以上は 1。
func normalizeZScore(z float64) float64 {
	if z <= zScoreThreshold {
		return 0
	}
	return math.Min((z-zScoreThreshold)/(anomalyScoreZCeiling-zScoreThreshold), 1)
}

// AnomalyDetector はプロセス実行パターンの外れ値を検出します
type AnomalyDetector struct {
	pool       *pgxpool.Pool
	alertStore AlertSaver
}

// AlertSaver は検知エンジンへの依存を最小化するインターフェース
type AlertSaver interface {
	SaveAlert(ctx context.Context, alert *StoredAlert) error
}

// NewAnomalyDetector は新しい AnomalyDetector を返します。
func NewAnomalyDetector(pool *pgxpool.Pool, alertStore AlertSaver) *AnomalyDetector {
	return &AnomalyDetector{
		pool:       pool,
		alertStore: alertStore,
	}
}

// Run は hourly goroutine として実行します。
// 1時間ごとにベースライン更新 → 異常スコア計算 → アラート生成
func (d *AnomalyDetector) Run(ctx context.Context) {
	// **窓の長さは ticker と同じ変数から渡す。** 2 か所に数字を書くと、
	// 片方だけ直したときに「毎回弾かれる」か「二重に走る」が静かに起きる。
	const every = 1 * time.Hour

	// 起動直後に一度実行する。
	//
	// ★**ここは包まれていなかった。** 起動時の 1 回だけ素の `runOnce` を
	// 呼んでいたので、(1) その回が `edr_scheduler_runs_total` に入らず、
	// (2) 2 レプリカが同時に起動すると**必ず 2 回走った**。実測 (2026-09-23
	// 20:52:29): 同じ「異常なプロセス実行パターン」が 2 行できていた。
	tick.Exclusive(ctx, d.pool, "anomaly_detector", every, d.runOnce)

	ticker := time.NewTicker(every)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tick.Exclusive(ctx, d.pool, "anomaly_detector", every, d.runOnce)
		}
	}
}

func (d *AnomalyDetector) runOnce(ctx context.Context) {
	// **どちらもログ止まりでした。** ベースラインが更新できないまま
	// 異常検知を続けると、古い土台の上で判定し続けます —— 回っている
	// ことは計測に出ますが、何もできていないことは出ませんでした。
	if err := d.UpdateBaselines(ctx); err != nil {
		tick.Fail(ctx, err, "プロセスベースライン更新エラー")
	}
	if err := d.DetectAnomalies(ctx); err != nil {
		tick.Fail(ctx, err, "異常検知エラー")
	}
}

// UpdateBaselines は過去7日の events テーブルからプロセスベースラインを更新します。
// events テーブルの raw_data JSONB から process_name を取得します。
// process_name カラムが存在しない場合（raw_data に含まれない場合）は空の結果を返してエラーにしません。
func (d *AnomalyDetector) UpdateBaselines(ctx context.Context) error {
	_, err := d.pool.Exec(ctx, `
		INSERT INTO process_baselines (agent_id, process_name, hour_of_day, exec_count, avg_count, std_dev, updated_at)
		SELECT
		    agent_id,
		    process_name,
		    hour::SMALLINT AS hour_of_day,
		    -- **ここの COUNT(*) は「実行回数」ではありません。** 内側の sub は
		    -- (端末, プロセス, 時刻, 日) ごとに 1 行なので、外側から見た COUNT(*) は
		    -- **その時間帯に記録のあった日数**（最大 baselineWindow=7）です。
		    --
		    -- 以前はこれを列名どおり実行回数として扱い、COUNT(*) / 7 を avg_count に
		    -- 入れていました。結果、**avg_count は構造上ぜったいに 1 を超えません**
		    -- （1/7=0.143, 2/7=0.286 …）。検証EC2 の実測では 36,295 行すべてが
		    -- 0.143〜0.857、平均 0.230 でした。実際の平均実行回数は 136 回です。
		    --
		    -- z = (実測 - 平均) / 標準偏差 の平均が常に ~0 なので、**毎時何十回も動く
		    -- 通常プロセスは必ず異常判定されます。** sh / ps / pgrep / getent / snap /
		    -- wget / kworker が 24 時間で 920 件のアラートになっていました
		    -- （毎時 16 件、同じ時間帯で試算して修正後は 0 件）。
		    --
		    -- 長く見えなかったのは、この検知器の書き込みが RLS に拒まれていて
		    -- **アラートが 1 件も保存されていなかった**からです（migration 453 以降、
		    -- PR #897 で解消）。塞がっていた口が開いて初めて出てきました。
		    SUM(daily_count) AS exec_count,
		    AVG(daily_count) AS avg_count,
		    COALESCE(STDDEV(daily_count), 0) AS std_dev,
		    NOW() AS updated_at
		FROM (
		    SELECT
		        agent_id,
		        process_name,
		        EXTRACT(HOUR FROM timestamp) AS hour,
		        DATE(timestamp) AS day,
		        COUNT(*) AS daily_count
		    FROM (
		        SELECT
		            agent_id,
		            time AS timestamp,
		            NULLIF(TRIM(raw_data->>'process_name'), '') AS process_name
		        FROM events
		        -- make_interval(days => $1) は $1 を int として使う。以前の
		        -- ($1 || ' days')::INTERVAL は $1 を text 推論させ、pgx が int の
		        -- baselineWindow を text OID にエンコードできず実行時失敗していた
		        -- ("unable to encode 7 into text format")。int 単一文脈に統一。
		        --
		        -- event_type の絞り込みは検知側(DetectAnomalies)と必ず一致させること。
		        -- 片方だけ絞ると INNER JOIN が空振りして検知が黙って止まる。
		        WHERE event_type = 'process'
		          AND time >= NOW() - make_interval(days => $1)
		    ) raw
		    WHERE process_name IS NOT NULL AND process_name != ''
		    GROUP BY agent_id, process_name, hour, day
		) sub
		GROUP BY agent_id, process_name, hour
		ON CONFLICT (agent_id, process_name, hour_of_day) DO UPDATE
		SET
		    exec_count = EXCLUDED.exec_count,
		    avg_count  = EXCLUDED.avg_count,
		    std_dev    = EXCLUDED.std_dev,
		    updated_at = NOW()
	`, baselineWindow)
	if err != nil {
		// process_name が raw_data に存在しない場合などは無視する
		slog.Warn("UpdateBaselines: SQLエラー (無視します)", "error", err)
		return err
	}

	slog.Info("プロセスベースラインを更新しました")
	return nil
}

// anomalyRow は DetectAnomalies のクエリ結果を格納します。
type anomalyRow struct {
	agentID     string
	processName string
	actualCount int
	avgCount    float64
	stdDev      float64
	hourOfDay   int
}

// DetectAnomalies は直近1時間のプロセス実行をベースラインと比較します。
// Zスコア = (実測値 - 平均) / 標準偏差
// Zスコア > zScoreThreshold でアラート生成
func (d *AnomalyDetector) DetectAnomalies(ctx context.Context) error {
	currentHour := time.Now().Hour()

	// 直近1時間のプロセス実行数をカウントし、ベースラインと結合する
	rows, err := d.pool.Query(ctx, `
		SELECT
		    recent.agent_id,
		    recent.process_name,
		    recent.actual_count,
		    b.avg_count,
		    b.std_dev,
		    $1::SMALLINT AS hour_of_day
		FROM (
		    SELECT
		        agent_id,
		        NULLIF(TRIM(raw_data->>'process_name'), '') AS process_name,
		        COUNT(*) AS actual_count
		    FROM events
		    -- event_type の絞り込みは必須。process_name は process だけでなく
		    -- image_load / registry / file / network も持つため、これが無いと
		    -- 「プロセス実行回数の異常」が実際には「そのプロセス名を含む任意の
		    -- イベント数」になる。実機(2026-08-05)では image_load 経由で DLL 名が
		    -- 流入し、kernel32.dll / crypt32.dll といった名前で
		    -- 「異常なプロセス実行パターン」アラートが1件ずつ量産されていた。
		    WHERE event_type = 'process'
		      AND time >= NOW() - INTERVAL '1 hour'
		      AND NULLIF(TRIM(raw_data->>'process_name'), '') IS NOT NULL
		    GROUP BY agent_id, process_name
		) recent
		INNER JOIN process_baselines b
		    ON b.agent_id    = recent.agent_id
		   AND b.process_name = recent.process_name
		   AND b.hour_of_day  = $1::SMALLINT
		WHERE recent.actual_count > $2
	`, currentHour, minSampleCount)
	if err != nil {
		// process_name が raw_data に存在しない / テーブルが空の場合は無視する
		slog.Warn("DetectAnomalies: クエリエラー (無視します)", "error", err)
		return err
	}
	defer rows.Close()

	var candidates []anomalyRow
	for rows.Next() {
		var r anomalyRow
		if err := rows.Scan(
			&r.agentID,
			&r.processName,
			&r.actualCount,
			&r.avgCount,
			&r.stdDev,
			&r.hourOfDay,
		); err != nil {
			slog.Warn("DetectAnomalies: 行スキャンエラー", "error", err)
			continue
		}
		candidates = append(candidates, r)
	}
	if err := rows.Err(); err != nil {
		// **途中までの候補で「異常なし」を出しません。**
		// 読めなかった行の中に異常があっても、返り値は nil のままです。
		slog.Error("DetectAnomalies: 候補の読み出しが途中で失敗しました", "error", err)
		return err
	}

	// 1 回の実行で見つかった異常はエージェント単位に束ねます。
	//
	// 以前はプロセス 1 件につきアラート 1 件でした。この検知器は「その時間帯に
	// 普段より多く動いたプロセス」を全部拾うので、SSH ログインのように多数の
	// プロセスを一斉に起動する事象では **1 回の実行で同一秒に約 100 件**の
	// アラートが生まれます(検証EC2 実測)。SOC 画面ではこれが本物の検知を
	// 押し流します —— 実際、24 時間続いた RDP ブルートフォースがこの山に
	// 埋もれて気付かれませんでした。
	//
	// 束ねても情報は落としません。プロセス名・実行回数・平均・z は説明文に
	// 列挙し、生データは anomaly_scores に 1 行ずつ残ります。
	var findings []anomalyFinding
	for _, r := range candidates {
		zScore := d.calcZScore(float64(r.actualCount), r.avgCount, r.stdDev)

		if zScore <= zScoreThreshold {
			continue
		}

		// anomaly_scores に記録。この後 buildAnomalyAlerts で抑制される分も
		// 記録します (anomalyLowBaselineMinCount のコメント参照)。抑制したか
		// どうかも一緒に残します —— 生データを保ったまま、読み出し側が同じ
		// 判断を再現できるようにするためです。
		if err := d.saveAnomalyScore(ctx, r, zScore, isLowBaselineNoise(r)); err != nil {
			slog.Warn("異常スコアの保存に失敗しました",
				"agent_id", r.agentID,
				"process", r.processName,
				"error", err,
			)
		}

		findings = append(findings, anomalyFinding{row: r, zScore: zScore})
	}

	alerts, suppressed := buildAnomalyAlerts(findings)
	if suppressed > 0 {
		slog.Info("頻度異常: ベースラインが低いプロセスの小規模な増加を抑制しました",
			"suppressed", suppressed,
			"min_count", anomalyLowBaselineMinCount,
		)
	}

	for _, alert := range alerts {
		if err := d.alertStore.SaveAlert(ctx, alert); err != nil {
			metrics.AlertDropped("anomaly", err, alert.Title)
			continue
		}

		slog.Info("異常なプロセス実行パターンを検出しました",
			"agent_id", alert.AgentID,
			"title", alert.Title,
			"severity", alert.Severity,
		)
	}

	return nil
}

// anomalyFinding は 1 プロセス分の頻度異常。エージェント単位に束ねるまでの
// 中間表現です。
type anomalyFinding struct {
	row    anomalyRow
	zScore float64
}

// buildAnomalyAlerts は z 閾値を超えた異常を、保存すべきアラートに変換します。
// 低ベースラインの小規模な増加を落とし、残りをエージェント単位に束ねます。
// 返り値の2つ目は落とした件数。
//
// DB を触らないのは、この判断こそがテストしたい部分だからです。既存の
// anomaly_baseline_average_test.go はベースライン SQL をソース走査で見張って
// いますが、**何を鳴らし何を落とすかは一度もテストされていません**でした ——
// アラート数で最大の供給源であり、2 度のバグ修正(#666, #901)を経てもです。
func buildAnomalyAlerts(findings []anomalyFinding) ([]*StoredAlert, int) {
	perAgent := make(map[string][]anomalyFinding)
	var agentOrder []string
	suppressed := 0

	for _, f := range findings {
		if isLowBaselineNoise(f.row) {
			suppressed++
			continue
		}
		if _, seen := perAgent[f.row.agentID]; !seen {
			agentOrder = append(agentOrder, f.row.agentID)
		}
		perAgent[f.row.agentID] = append(perAgent[f.row.agentID], f)
	}

	var alerts []*StoredAlert
	for _, agentID := range agentOrder {
		group := perAgent[agentID]
		// z の大きい順。同点は名前順で、実行ごとに説明文が揺れないようにする。
		sort.Slice(group, func(i, j int) bool {
			if group[i].zScore != group[j].zScore {
				return group[i].zScore > group[j].zScore
			}
			return group[i].row.processName < group[j].row.processName
		})

		top := group[0]

		// severity / anomaly_score は群の最大値。
		// severity は zScore に応じて上げるが anomalyMaxSeverity で頭打ちにする
		// (頻度異常は情報提供レベルの弱い信号であり、単独で auto-isolate 帯に
		// 達してはならない。詳細は anomalyMaxSeverity のコメント参照)。
		severity := int(math.Min(anomalyMaxSeverity, top.zScore))
		if severity < 1 {
			severity = 1
		}

		title := "異常なプロセス実行パターン: " + top.row.processName
		if len(group) > 1 {
			title = fmt.Sprintf("異常なプロセス実行パターン: %d件のプロセス (最大: %s)",
				len(group), top.row.processName)
		}

		alerts = append(alerts, &StoredAlert{
			RuleKey: detectorKey("frequency_anomaly"),
			Source:  AlertSourceFrequencyAnomaly,
			ID:      generateAlertID(),
			AgentID: agentID,
			// RuleID は空: alerts.rule_id は uuid 型。非UUID文字列を入れると
			// INSERT が 22P02 で失敗しアラートが保存されない(engine と同じ規約)。
			// 検知器の識別は RuleName が担う。
			RuleName:    "ML異常検知",
			Severity:    severity,
			Status:      "open",
			Title:       title,
			Description: anomalyDescription(agentID, group),
			// alerts.anomaly_score は 0–1 の契約。生の z は description と
			// anomaly_scores テーブルに残る。
			AnomalyScore:  normalizeZScore(top.zScore),
			AnomalySource: AnomalySourceZScore,
			CreatedAt:     time.Now(),
			UpdatedAt:     time.Now(),
		})
	}
	return alerts, suppressed
}

// anomalyDescription は束ねた異常の説明文を組み立てます。
// findings は z の降順である前提です(空では呼ばれません)。
func anomalyDescription(agentID string, findings []anomalyFinding) string {
	top := findings[0]
	if len(findings) == 1 {
		return fmt.Sprintf(
			"プロセス '%s' のエージェント %s における実行回数が異常です。"+
				"直近1時間の実行数: %d, 期待値(平均): %.2f, 標準偏差: %.2f, Zスコア: %.2f (時間帯: %02d時台)",
			top.row.processName, agentID, top.row.actualCount, top.row.avgCount,
			top.row.stdDev, top.zScore, top.row.hourOfDay,
		)
	}

	shown := findings
	if len(shown) > anomalyMaxProcessesInDescription {
		shown = shown[:anomalyMaxProcessesInDescription]
	}

	desc := fmt.Sprintf(
		"エージェント %s で %d 件のプロセスの実行回数が異常です (時間帯: %02d時台)。Zスコアの大きい順:",
		agentID, len(findings), top.row.hourOfDay,
	)
	for _, f := range shown {
		desc += fmt.Sprintf("\n  - '%s' 実行数: %d, 期待値(平均): %.2f, 標準偏差: %.2f, Zスコア: %.2f",
			f.row.processName, f.row.actualCount, f.row.avgCount, f.row.stdDev, f.zScore)
	}
	// 切り詰めたことは必ず書く。黙って上位だけ出すと「これで全部」と読まれます。
	if omitted := len(findings) - len(shown); omitted > 0 {
		desc += fmt.Sprintf("\n  ... 他 %d 件 (全件は anomaly_scores テーブル)", omitted)
	}
	return desc
}

// calcZScore は Zスコアを計算します。
//
// 標準偏差には下限 √平均 を敷きます。**「ばらつきが無い」を「1 回でも増えたら
// 異常」に翻訳してはいけません。**
//
// 以前は std_dev == 0 のとき actual > avg なら無条件に zScoreThreshold+1 を
// 返していました。7 日間たまたま同じ回数だったプロセスが 1 回多く動いただけで
// 発報します。検証EC2 の実測では、ある 1 時間の候補 66 件のうち 4 件がこの
// 分岐で出ていました。
//
// 実行回数はカウントデータなので、ばらつきの目安はポアソン分布の √平均です。
// 観測された標準偏差がそれを下回るときは、**観測期間が短くてまだ揺れが
// 出ていないだけ**と見て √平均を使います（平均 1 未満は 1 で下支え）。
// これで「平均 136 回のプロセスが 137 回動いた」は z≈0.09 になり、
// 「平均 136 回が 500 回動いた」は z≈31 のまま残ります。
func (d *AnomalyDetector) calcZScore(actual, avg, stdDev float64) float64 {
	sd := math.Max(stdDev, math.Sqrt(math.Max(avg, 1)))
	return (actual - avg) / sd
}

// isLowBaselineNoise は「平均 1 回/時 未満のプロセスの小規模な増加」を判定します。
// anomalyLowBaselineMinCount のコメントにある通り、この群の実体は SSH ログインの
// たびに動くスクリプトです。
//
// 判定をここに切り出しているのは、アラート化の抑制 (buildAnomalyAlerts) と
// anomaly_scores への記録 (saveAnomalyScore) が同じ条件を使う必要があるからです。
// 片方だけ書き換わると、アラートには出ないのに行動ベースライン画面には出る
// (あるいはその逆) という食い違いが再発します。
func isLowBaselineNoise(r anomalyRow) bool {
	return r.avgCount < 1 && r.actualCount < anomalyLowBaselineMinCount
}

// saveAnomalyScore は anomaly_scores テーブルに異常スコアを記録します。
// suppressed は「アラートとしては落とした」ことを示します。行は残すので、
// 後から閾値を測り直せます。
func (d *AnomalyDetector) saveAnomalyScore(ctx context.Context, r anomalyRow, zScore float64, suppressed bool) error {
	_, err := d.pool.Exec(ctx, `
		INSERT INTO anomaly_scores (agent_id, process_name, z_score, hour_of_day, event_count, detected_at, suppressed)
		VALUES ($1::UUID, $2, $3, $4, $5, NOW(), $6)
	`, r.agentID, r.processName, zScore, r.hourOfDay, r.actualCount, suppressed)
	return err
}
