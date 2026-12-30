// Package detection — StatAnomalyDetector implements statistical anomaly detection
// using Welford's online algorithm for numerically stable running mean/variance.
//
// This detector tracks per-user-per-metric baselines in memory and can detect
// anomalies in real time as events stream in, without requiring a batch job.
// Baselines are optionally persisted to/loaded from the ueba_baselines table.
package detection

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/store"
	"github.com/edr-platform/server/internal/tick"
)

// ─── Types ───────────────────────────────────────────────────

// MetricBaseline tracks the statistical baseline for a single user+metric pair
// using Welford's online algorithm.
type MetricBaseline struct {
	Mean    float64
	StdDev  float64
	Min     float64
	Max     float64
	SampleN int
	// M2 is the running sum of squared deviations (Welford internal state).
	m2        float64
	UpdatedAt time.Time
}

// AnomalyResult describes whether a sampled value is anomalous and by how much.
type AnomalyResult struct {
	MetricName string
	Baseline   float64 // current mean
	Actual     float64
	ZScore     float64
	IsAnomaly  bool
	Severity   string // low / medium / high / critical
	// Description は保存時の説明文。空なら saveUEBAAnomaly が既定の
	// 「基準値 X に対し Y (z=Z)」形式を組み立てる。時刻特徴量のように
	// z-score を使わない判定が、その語彙で説明できるようにするための欄。
	Description string
}

// ─── Detector ────────────────────────────────────────────────

// StatAnomalyDetector detects statistical anomalies using Z-score and Welford's
// online algorithm.  It is safe for concurrent use.
type StatAnomalyDetector struct {
	mu        sync.RWMutex
	baselines map[string]*MetricBaseline // key: "userKey:metricName"
}

// NewStatAnomalyDetector creates a new, empty StatAnomalyDetector.
func NewStatAnomalyDetector() *StatAnomalyDetector {
	return &StatAnomalyDetector{
		baselines: make(map[string]*MetricBaseline),
	}
}

// baselineKey returns the map key for a user+metric pair.
func baselineKey(userKey, metric string) string {
	return userKey + ":" + metric
}

// UpdateBaseline updates the running baseline for a user+metric pair using
// Welford's online algorithm for numerical stability.
//
// Algorithm:
//
//	n++
//	delta  = x - mean
//	mean  += delta / n
//	delta2 = x - mean
//	M2    += delta * delta2
//	variance = M2 / (n-1)  if n > 1 else 0
//	stddev   = sqrt(variance)
func (d *StatAnomalyDetector) UpdateBaseline(userKey, metric string, value float64) {
	key := baselineKey(userKey, metric)

	d.mu.Lock()
	defer d.mu.Unlock()

	b, exists := d.baselines[key]
	if !exists {
		b = &MetricBaseline{
			Min: value,
			Max: value,
		}
		d.baselines[key] = b
	}

	b.SampleN++
	delta := value - b.Mean
	b.Mean += delta / float64(b.SampleN)
	delta2 := value - b.Mean
	b.m2 += delta * delta2

	if b.SampleN > 1 {
		variance := b.m2 / float64(b.SampleN-1)
		b.StdDev = math.Sqrt(variance)
	} else {
		b.StdDev = 0
	}

	if value < b.Min {
		b.Min = value
	}
	if value > b.Max {
		b.Max = value
	}
	b.UpdatedAt = time.Now()
}

// CheckAnomaly checks whether value is anomalous for the given user+metric.
//
// 段階は z で決めるが、**その前に方向と跳ね幅の門を通す**
// （`deviationIsWorthReporting`。なぜ要るのかは実測つきでそこに書いてある）:
//
//   - 下向き（z ≤ 0）は異常としない
//   - 上向きでも、基準値の 3 倍かつ +10 件に届かない跳ねは異常としない
//
// 門を通ったあとの段階:
//   - Z ≥ 4.0  → critical
//   - Z ≥ 3.0  → high
//   - Z ≥ 2.0  → medium
//   - otherwise  → low (not anomalous)
func (d *StatAnomalyDetector) CheckAnomaly(userKey, metric string, value float64) AnomalyResult {
	key := baselineKey(userKey, metric)

	d.mu.RLock()
	b, exists := d.baselines[key]
	d.mu.RUnlock()

	result := AnomalyResult{
		MetricName: metric,
		Actual:     value,
	}

	if !exists || b.SampleN < 3 {
		// Too few samples to form a meaningful baseline.
		return result
	}

	result.Baseline = b.Mean

	var zScore float64
	if b.StdDev > 0 {
		zScore = (value - b.Mean) / b.StdDev
	} else if value > b.Mean {
		// Zero variance: any higher value is infinitely anomalous; cap at 5.
		zScore = 5.0
	}

	result.ZScore = zScore

	// ★**方向と跳ね幅で門を置く。** z の段階（2/3/4σ）はそのまま残すが、
	// 下向きの逸脱と、絶対量として小さすぎる跳ねは異常として扱わない。
	// 理由は下の anomalyJumpFloor / 方向の節に実測で書いてある。
	if !deviationIsWorthReporting(value, b.Mean) {
		result.Severity = "low"
		return result
	}

	switch {
	case zScore >= 4.0:
		result.IsAnomaly = true
		result.Severity = "critical"
	case zScore >= 3.0:
		result.IsAnomaly = true
		result.Severity = "high"
	case zScore >= 2.0:
		result.IsAnomaly = true
		result.Severity = "medium"
	default:
		result.Severity = "low"
	}

	return result
}

// 跳ね幅の下限。**どちらも満たさないと異常として扱わない。**
//
//	minJumpRatio     基準値の何倍まで跳ねたか（相対）
//	minJumpAbsolute  基準値から何件ぶん離れたか（絶対）
//
// 相対だけだと、基準値が小さい指標（毎分 1〜2 件）が些細な差で鳴る。絶対だけだと、
// 基準値が大きい指標（毎分 200 件）の倍増を見落とす。両方を課す。
const (
	minJumpRatio    = 3.0
	minJumpAbsolute = 10.0
)

// deviationIsWorthReporting は、z の段階に進めてよい逸脱かを答える。
//
// ★**1 分窓の件数に z 検定の前提は無い。** この分布はバースト的で裾が重く、
// 標準偏差が平均を超える。だから 4σ の外は「めったに無い」ではなく日常である。
//
//	実測 (2026-11-17、検証 EC2、7 日、利用者×指標):
//	  4σ の外に出た窓の割合   0.08% 〜 1.56%   ← 正規分布なら 0.006%（100〜250 倍）
//	  root の process_exec    平均 91.7 / 標準偏差 168.2 / p50 58 / p99 958 / 最大 9,600
//	  root の file_op         平均 191.0 / 標準偏差 628.3 / p50 3 / p99 2,956
//
// その結果 30 日で critical が 7,705 件出ていて、**利用者 15 人のうち 12 人が
// インサイダー脅威のリスクスコア 100 に張り付いていた**（順位として何も伝えない）。
//
// ★**方向**: 件数の指標では「増えた」方だけが信号である。もっとも明快な実例は
// `ec2-user` の `dns_query_count` で、平均 6.0・標準偏差 0.2・p50 から最大まで
// すべて 6 ——「毎分ちょうど 6 回」の利用者である。ここで 1 回だけ 5 回になると
// z = −5 で **critical** になり、7 日で 147 件出ていた。**暇な 1 分を critical と
// 呼んでいた。** 以前は `math.Abs(zScore)` で段階を決めていたのでこうなった。
//
// 「静かになったこと」自体が信号になる場面（攻撃者が止めた等）はあるが、
// それは 1 分窓の件数では測れない —— 窓が閉じるのはイベントが来たときだけなので、
// 本当に止まった端末はこの指標に 1 件も現れない（[[feedback_quiet_window_gives_the_opposite_answer]]）。
//
// ★**跳ね幅**: 上向きでも、基準値の 3 倍かつ +10 件に届かない跳ねは落とす。
// `nobody` の `process_exec` は平均 17.9・標準偏差 4.5 なので 37 件で z = 4.2
// （critical）になるが、絶対量としては毎分 18 件が 37 件になっただけである。
//
//	実測 (同じ 7 日、候補の突き合わせ):
//	  現行（両方向 4σ）          762 件   25 件以上の利用者 7 / 10 人
//	  方向だけ直す                616 件                    6 / 10 人
//	  方向＋跳ね幅（これ）        381 件                    3 / 10 人
//	  自分の履歴の p99.9           62 件                    0 / 10 人
//
// p99.9 を採らなかったのは、**定義上どの利用者も同じ割合で当たる**ので、件数で
// 順位を付けるリスクスコアが再び全員同じ値に寄るからである（順位を付けるには
// 艦隊内の相対か逸脱の大きさで測る設計が要る。負債台帳 P4-30）。
// ★**方向の条件をここに書いていない理由。** 最初の版は先頭に
// `if zScore <= 0 { return false }` を置いていたが、**変異で到達不能だと分かった** ——
// 下向き（value < mean、件数の平均は正）は必ず `value < mean*3` も満たすので、
// 相対の下限が先に落とす。その行を消しても振る舞いは 1 つも変わらなかった。
//
// 方向が実際に効いているのは `CheckAnomaly` の段階の switch で、
// `math.Abs(zScore)` を `zScore` に変えた箇所である。ここで二重に書くと、
// **ゲートに守られていない行をゲートがあるかのように見せる**ことになる。
//
// 下向きが異常にならないことは `TestAQuieterMinuteIsNotAnAnomaly` と
// `TestDownwardDeviationsAreNeverAnomalies` が**振る舞いとして**固定している
// （実装の行ではなく結果を見るので、下限を緩めたときに落ちる）。
func deviationIsWorthReporting(value, mean float64) bool {
	if value < mean*minJumpRatio {
		return false
	}
	return value-mean >= minJumpAbsolute
}

// ─── DB Persistence ──────────────────────────────────────────

// LoadBaselinesFromDB loads ueba_baselines from the database into memory.
// pool must be *pgxpool.Pool.
func (d *StatAnomalyDetector) LoadBaselinesFromDB(pool interface{}) error {
	p, ok := pool.(*pgxpool.Pool)
	if !ok {
		return nil
	}

	ctx := context.Background()

	// Check if the table exists before querying it.
	tableExists := store.TableIsThere(ctx, p, "ueba_baselines")
	if !tableExists {
		slog.Debug("anomaly_detector: ueba_baselines table does not exist yet")
		return nil
	}

	rows, err := p.Query(ctx, `
		SELECT user_key, metric_name, mean, std_dev, sample_count, updated_at
		FROM ueba_baselines
	`)
	if err != nil {
		slog.Warn("anomaly_detector: failed to load baselines", "error", err)
		return err
	}
	defer rows.Close()

	d.mu.Lock()
	defer d.mu.Unlock()

	loaded := 0
	for rows.Next() {
		var userKey, metricName string
		var mean, stdDev float64
		var sampleCount int
		var updatedAt time.Time

		if err := rows.Scan(&userKey, &metricName, &mean, &stdDev, &sampleCount, &updatedAt); err != nil {
			continue
		}

		key := baselineKey(userKey, metricName)
		d.baselines[key] = &MetricBaseline{
			Mean:      mean,
			StdDev:    stdDev,
			SampleN:   sampleCount,
			UpdatedAt: updatedAt,
		}
		loaded++
	}
	if err := rows.Err(); err != nil {
		// **途中までのベースラインで異常判定を始めません。**
		// 下の "loaded baselines count=N" が、全件読めたときと同じ姿で
		// 出ます。足りないベースラインの分だけ、異常が異常に見えなく
		// なります。
		slog.Error("anomaly_detector: ベースラインの読み出しが途中で失敗しました", "error", err)
		return err
	}

	slog.Info("anomaly_detector: loaded baselines", "count", loaded)
	return nil
}

// SaveBaselinesToDB persists current in-memory baselines back to ueba_baselines.
// pool must be *pgxpool.Pool.
func (d *StatAnomalyDetector) SaveBaselinesToDB(pool interface{}) error {
	p, ok := pool.(*pgxpool.Pool)
	if !ok {
		return nil
	}

	ctx := context.Background()

	// Ensure the table exists.
	tableExists := store.TableIsThere(ctx, p, "ueba_baselines")
	if !tableExists {
		slog.Debug("anomaly_detector: ueba_baselines table does not exist — skipping save")
		return nil
	}

	d.mu.RLock()
	// Copy snapshot to avoid holding the lock during DB writes.
	entries := make([]baselineRow, 0, len(d.baselines))
	for k, b := range d.baselines {
		// Split key back into userKey:metricName.
		//
		// ★ **最後のコロンで割る。最初ではない。**
		//
		// 利用者名はテレメトリ由来で、コロンを含むものが実在する ——
		// Linux の uid 解決が名前を引けなかったときに返す "uid:70" が
		// まさにそれ。最初のコロンで割ると
		//
		//	"uid:70:process_exec_count" → username="uid" / metric="70:process_exec_count"
		//
		// になり、実在しない利用者「uid」と意味不明なメトリクスが DB に入る。
		// 検証環境で実際にこの行が書かれた (2026-09-01)。読み戻しは
		// baselineKey が単純結合なので偶然元に戻るが、**この表を直接読む
		// 画面 (ueba_advanced_handler の ListBaselines / GetUserBehavior) は
		// 壊れた値をそのまま出す。**
		//
		// メトリクス名は書き込み側 (uebaEventMetrics) が持つ固定の識別子で、
		// コロンを含まない。したがって最後のコロンが境界である。
		idx := strings.LastIndex(k, ":")
		if idx < 0 {
			continue
		}
		entries = append(entries, baselineRow{
			userKey:    k[:idx],
			metricName: k[idx+1:],
			b:          *b,
		})
	}
	d.mu.RUnlock()

	// ★**1 回の往復でまとめて送る（pgx.Batch）。**
	//
	// 以前は 1 件ずつ Exec していた。検証 EC2 では 1 件あたり約 35ms かかり、
	// 133 件の保存に 4〜5 秒。api の終了時の保存（RunPersistence）は最長 3 秒
	// しか待てないので（graceful.ServeUntilDrained の Final）、**86 件まで
	// 書いたところで DB が閉じられ、残り 47 件が closed pool で失われていた**
	// （実測 2026-11-09 13:27Z）。文は 1 件ずつのときと同じで、失敗も 1 件ずつ数える。
	// Same two-generation column split as ueba_anomalies: migration 121 created
	// this table with username/baseline_value/std_deviation/sample_days
	// (username and baseline_value are NOT NULL with no default), and 205
	// bolted on user_key/mean/std_dev/sample_count for the Go code without
	// relaxing the originals. Writing only the 205 names failed every insert,
	// so no baseline was ever persisted — which also means CheckAnomaly had
	// nothing to restore on restart.
	//
	// The casts are load-bearing: username is VARCHAR(255) while user_key is
	// TEXT, so reusing one placeholder across both without casting makes
	// Postgres deduce a single conflicting type and reject the statement.
	//
	// ueba_advanced_handler.go selects by username, so dropping the NOT NULL
	// instead would leave that view empty while the write "succeeded".
	saved, err := saveBaselineBatch(ctx, p, entries)
	if err != nil {
		// ★**まとめて送ると、1 件の失敗で全件が巻き戻る**（pgx.Batch は 1 つの
		// 暗黙のトランザクション）。以前の 1 件ずつなら、失敗した 1 件だけを
		// 失っていた。username は VARCHAR(255) で、テレメトリ由来の長い名前は
		// その 1 件だけ落ちうる。だから失敗したら 1 件ずつに戻して書き直す
		// （遅いが、失うのは失敗した行だけ）。
		slog.Warn("anomaly_detector: ベースラインの一括保存に失敗したので 1 件ずつ保存し直します", "error", err)
		saved = saveBaselineRows(ctx, p, entries)
	}

	slog.Info("anomaly_detector: saved baselines", "count", saved)
	return nil
}

// RunPersistence periodically writes the in-memory baselines back to
// ueba_baselines, and writes once more on shutdown. Blocks until ctx is done.
//
// ★ **SaveBaselinesToDB には本番の呼び出し元が1つも無かった。**
//
// LoadBaselinesFromDB だけが起動時に呼ばれており、読む相手は常に空の表だった
// (検証環境の ueba_baselines は 0 行)。つまりベースラインは server-api の
// 再起動ごとに全消去され、CheckAnomaly は毎回サンプル 0 件からやり直していた。
//
// これは静かに検知を歪める。CheckAnomaly はサンプル 3 件から判定を始め、
// 分散が 0 のときは「大きい値は無限に異常」として z=5.0 を返すので、
// 再起動直後の数件で critical が出る。「学習済みのベースライン」を名乗る
// 仕組みが、実際には「直近の起動からのベースライン」だった。
//
// 保存間隔は既定 10 分。落ちた場合に失う学習はその分だけで、次の起動で
// 続きから積める。
func (d *StatAnomalyDetector) RunPersistence(ctx context.Context, pool interface{}, interval time.Duration) {
	if interval <= 0 {
		interval = 10 * time.Minute
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			// 終了時にもう一度。ctx はもう死んでいるので、保存側は
			// context.Background() を使う SaveBaselinesToDB に委ねる。
			tick.Run(context.Background(), uebaBaselineWorker, d.saveOnce(pool))
			return
		case <-t.C:
			tick.Run(ctx, uebaBaselineWorker, d.saveOnce(pool))
		}
	}
}

// uebaBaselineWorker は周期実行の記録に使う名前。
//
// ★ **回ったことを残すのは、この修正の本題そのもの。**
//
// SaveBaselinesToDB は本番の呼び出し元が1つも無く、ueba_baselines は 0 行の
// まま「ベースラインを読み込みました count=0」とだけ出ていた。**動いていない
// ことが、動いているのと同じ見え方をしていた。** ここを tick.Run で包まないと、
// 呼び出し元を足した後も同じことが起きる —— 回っているのか、一度も回って
// いないのかが、外から区別できない。
const uebaBaselineWorker = "ueba_baseline_persist"

// saveOnce は tick.Run に渡す1回分の仕事。
func (d *StatAnomalyDetector) saveOnce(pool interface{}) func(context.Context) {
	return func(ctx context.Context) {
		if err := d.SaveBaselinesToDB(pool); err != nil {
			tick.Fail(ctx, err, "anomaly_detector: ベースライン保存に失敗しました")
		}
	}
}

// baselineRow は ueba_baselines の 1 行。
type baselineRow struct {
	userKey, metricName string
	b                   MetricBaseline
}

// upsertBaselineSQL は 1 行の保存。2 世代の列の両方に書く理由は SaveBaselinesToDB の注記。
// ★**sample_days には書かない。** 121 が作ったこの列は「日数」という
// 名前だが、ここが入れていたのは Welford の**標本数**（SampleN）だった
// —— sample_count と**同じ値**を両方に入れていた。ベースラインの
// 計算にそもそも「日」という概念が無い。
//
// **実測 (2026-11-23、検証 EC2)**: 138 行全部で両列が一致。
// process_exec_count は最大 118,445、network_bytes は 3,032,392 で、
// 「日数」として読むと 324 年・8,300 年になる。
//
// migration 563 で NULL を許し、既定値 30 を外したので、書かなければ
// NULL が入る（「30 日」という導入時の嘘も残らない）。
const upsertBaselineSQL = `
			INSERT INTO ueba_baselines (
				username, baseline_value, std_deviation,
				user_key, metric_name, mean, std_dev, sample_count, updated_at
			) VALUES (
				$1::text, $3::numeric, $4::numeric,
				$1::text, $2, $3::numeric, $4::numeric, $5::int, $6
			)
			ON CONFLICT (user_key, metric_name) DO UPDATE
			SET mean           = EXCLUDED.mean,
			    std_dev        = EXCLUDED.std_dev,
			    sample_count   = EXCLUDED.sample_count,
			    baseline_value = EXCLUDED.baseline_value,
			    std_deviation  = EXCLUDED.std_deviation,
			    updated_at     = EXCLUDED.updated_at
		`

// saveBaselineBatch は全行を 1 回の往復で保存します（pgx.Batch）。
//
// ★以前は 1 件ずつ Exec していた。検証 EC2 では 1 件あたり約 35ms かかり、
// 133 件で 4〜5 秒。api の終了時の保存（RunPersistence）は最長 3 秒しか
// 待てないので（graceful.ServeUntilDrained の Final）、**86 件まで書いた
// ところで DB が閉じられ、残り 47 件が closed pool で失われていた**
// （実測 2026-11-09 13:27Z）。
//
// どれか 1 件でも失敗したらエラーを返す（そのとき全件が巻き戻っている）。
func saveBaselineBatch(ctx context.Context, p *pgxpool.Pool, rows []baselineRow) (int, error) {
	if len(rows) == 0 {
		return 0, nil
	}
	batch := &pgx.Batch{}
	for _, r := range rows {
		batch.Queue(upsertBaselineSQL, r.userKey, r.metricName, r.b.Mean, r.b.StdDev, r.b.SampleN, r.b.UpdatedAt)
	}
	results := p.SendBatch(ctx, batch)
	for i, r := range rows {
		if _, err := results.Exec(); err != nil {
			_ = results.Close()
			return 0, fmt.Errorf("%d 件目（user_key=%s metric=%s）: %w", i+1, r.userKey, r.metricName, err)
		}
	}
	if err := results.Close(); err != nil {
		return 0, fmt.Errorf("一括保存を閉じられません: %w", err)
	}
	return len(rows), nil
}

// saveBaselineRows は 1 行ずつ保存し、失敗した行だけを失います（一括保存の
// 失敗時の戻り先）。
func saveBaselineRows(ctx context.Context, p *pgxpool.Pool, rows []baselineRow) int {
	saved := 0
	for _, r := range rows {
		if _, err := p.Exec(ctx, upsertBaselineSQL, r.userKey, r.metricName, r.b.Mean, r.b.StdDev, r.b.SampleN, r.b.UpdatedAt); err != nil {
			metrics.BackgroundFailed("anomaly_baseline", err, "anomaly_detector: failed to save baseline",
				"user_key", r.userKey,
				"metric", r.metricName,
				"error", err)
			continue
		}
		saved++
	}
	return saved
}
