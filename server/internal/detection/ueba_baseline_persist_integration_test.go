//go:build integration

package detection

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// TestSaveBaselinesToDBActuallyWrites は SaveBaselinesToDB の初回実行検査。
//
// ★ **この関数は本番で一度も実行されたことがない。**
//
// 本番の呼び出し元が1つも無く（起動時の LoadBaselinesFromDB だけが呼ばれていた）、
// 検証環境の ueba_baselines は 0 行だった。RunPersistence を結線したことで、
// この SQL は初めて実運用に出る。
//
// 同じ表の兄弟である saveUEBAAnomaly は、まさにこの形で壊れていた——
// migration 121 が username/anomaly_type/score を NOT NULL で作り、205 が
// 別名の列を足したあと、コードが 205 の列だけを埋めていたので全 INSERT が
// 制約違反で落ちていた。しかも Debug ログだったので誰も気付かなかった。
// **同じ二世代カラムを持つこの INSERT を、動かさずに信用してはいけない。**
//
// 純粋なロジックテストでは捕まらない（SQL を拒否できるのは本物の DB だけ）。
func TestSaveBaselinesToDBActuallyWrites(t *testing.T) {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		t.Skip("DATABASE_URL not set — skipping UEBA baseline persistence test")
	}
	ctx := context.Background()

	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Skipf("cannot connect to DATABASE_URL: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(ctx); err != nil {
		t.Skipf("DB ping failed: %v", err)
	}

	const user = "ueba-baseline-user"
	t.Cleanup(func() {
		if _, err := pool.Exec(ctx,
			`DELETE FROM ueba_baselines WHERE user_key = $1`, user); err != nil {
			t.Errorf("後片付けに失敗しました: %v", err)
		}
	})

	d := NewStatAnomalyDetector()
	for _, v := range []float64{4, 6, 5, 7, 3} {
		d.UpdateBaseline(user, "process_exec_count", v)
	}

	if err := d.SaveBaselinesToDB(pool); err != nil {
		t.Fatalf("SaveBaselinesToDB が失敗しました: %v", err)
	}

	// 両方の世代の列が埋まっていること。片方だけだと、読む側が分かれている
	// ぶん画面の半分が空になる（ueba_advanced_handler は username で引く）。
	//
	// ★**ただし sample_days だけは書かない。** 列の名前が「日数」なのに
	// 入っていたのは標本数だった（migration 563）。NULL であることを測る
	// —— `int` で受けると `cannot scan NULL into *int` で落ちるので、
	// 「書かなくなったこと」そのものがここの検査になる。
	var username, userKey, metricName string
	var baselineValue, stdDeviation, mean, stdDev float64
	var sampleDays *int
	var sampleCount int
	err = pool.QueryRow(ctx, `
		SELECT username, baseline_value, std_deviation, sample_days,
		       user_key, metric_name, mean, std_dev, sample_count
		FROM ueba_baselines WHERE user_key = $1`, user).
		Scan(&username, &baselineValue, &stdDeviation, &sampleDays,
			&userKey, &metricName, &mean, &stdDev, &sampleCount)
	if err != nil {
		t.Fatalf("保存された行を読めません（1行も書かれていない可能性）: %v", err)
	}
	if username != user || userKey != user {
		t.Errorf("username=%q user_key=%q、どちらも %q であるべき", username, userKey, user)
	}
	if metricName != "process_exec_count" {
		t.Errorf("metric_name = %q", metricName)
	}
	if sampleCount != 5 {
		t.Errorf("sample_count=%d、 5 であるべき", sampleCount)
	}
	if sampleDays != nil {
		t.Errorf("sample_days=%d が書かれています。中身は標本数で日数では無く、"+
			"新しい実装は書きません（migration 563）", *sampleDays)
	}
	if mean != 5 || baselineValue != 5 {
		t.Errorf("mean=%v baseline_value=%v、どちらも 5 であるべき", mean, baselineValue)
	}
	if stdDev <= 0 || stdDev != stdDeviation {
		t.Errorf("std_dev=%v std_deviation=%v、正の同値であるべき", stdDev, stdDeviation)
	}

	// 2回目の保存は UPSERT になること。ON CONFLICT の対象が実在する制約と
	// 一致していなければ、ここで重複キー違反になる。
	d.UpdateBaseline(user, "process_exec_count", 100)
	if err := d.SaveBaselinesToDB(pool); err != nil {
		t.Fatalf("2回目の SaveBaselinesToDB が失敗しました: %v", err)
	}
	var n int
	if err := pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM ueba_baselines WHERE user_key = $1`, user).Scan(&n); err != nil {
		t.Fatalf("件数を読めません: %v", err)
	}
	if n != 1 {
		t.Errorf("2回保存して %d 行。want 1 —— UPSERT になっていない", n)
	}
	var newCount int
	if err := pool.QueryRow(ctx,
		`SELECT sample_count FROM ueba_baselines WHERE user_key = $1`, user).Scan(&newCount); err != nil {
		t.Fatalf("sample_count を読めません: %v", err)
	}
	if newCount != 6 {
		t.Errorf("2回目の sample_count = %d、want 6 —— 更新されていない", newCount)
	}
}

// 読み書きの往復。保存した値が、次の起動で LoadBaselinesFromDB により
// そのまま復元されること。
//
// これが成立しないと「再起動でベースラインが消える」という元の問題が
// 形を変えて残る——書けてはいるが読めない、という形で。
func TestBaselineRoundTripsThroughDB(t *testing.T) {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Skipf("cannot connect: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(ctx); err != nil {
		t.Skipf("DB ping failed: %v", err)
	}

	const user = "ueba-roundtrip-user"
	t.Cleanup(func() {
		if _, err := pool.Exec(ctx,
			`DELETE FROM ueba_baselines WHERE user_key = $1`, user); err != nil {
			t.Errorf("後片付けに失敗しました: %v", err)
		}
	})

	writer := NewStatAnomalyDetector()
	for _, v := range []float64{10, 12, 14, 11, 13} {
		writer.UpdateBaseline(user, "file_op_count", v)
	}
	if err := writer.SaveBaselinesToDB(pool); err != nil {
		t.Fatalf("保存に失敗: %v", err)
	}

	// 別プロセスの起動を模して、空の検知器に読み込ませる。
	reader := NewStatAnomalyDetector()
	if err := reader.LoadBaselinesFromDB(pool); err != nil {
		t.Fatalf("読み込みに失敗: %v", err)
	}

	// 復元されたベースラインで判定できること。サンプル数も戻っていないと
	// CheckAnomaly の「3件未満は判定しない」に引っかかって黙る。
	r := reader.CheckAnomaly(user, "file_op_count", 500)
	if !r.IsAnomaly {
		t.Fatalf("復元後に 500 件/分 が異常になりません: %+v —— "+
			"ベースラインが往復していないか、sample_count が戻っていません", r)
	}
	if r.Baseline < 11.9 || r.Baseline > 12.1 {
		t.Errorf("復元された平均 = %v、want 12", r.Baseline)
	}
}

// コロンを含む利用者名が、正しい列に分かれて保存されること。
//
// ★ 検証環境で実際に壊れた形 (2026-09-01)。SaveBaselinesToDB は
// "userKey:metricName" のマップキーを**最初の**コロンで割っていたため、
// Linux の uid 解決が名前を引けなかったときに返す "uid:70" が
//
//	"uid:70:process_exec_count" → username="uid" / metric="70:process_exec_count"
//
// に化けた。読み戻しは baselineKey が単純結合なので偶然元に戻るので、
// **往復テストだけでは捕まらない。** 列の中身を直接見る必要がある。
func TestBaselineSplitsUsernameContainingColon(t *testing.T) {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Skipf("cannot connect: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(ctx); err != nil {
		t.Skipf("DB ping failed: %v", err)
	}

	const user = "uid:70" // 名前を引けなかった uid の実際の表記
	t.Cleanup(func() {
		if _, err := pool.Exec(ctx,
			`DELETE FROM ueba_baselines WHERE user_key = $1 OR user_key = 'uid'`, user); err != nil {
			t.Errorf("後片付けに失敗しました: %v", err)
		}
	})

	d := NewStatAnomalyDetector()
	for _, v := range []float64{3, 5, 4} {
		d.UpdateBaseline(user, "process_exec_count", v)
	}
	if err := d.SaveBaselinesToDB(pool); err != nil {
		t.Fatalf("保存に失敗: %v", err)
	}

	var userKey, metricName, username string
	err = pool.QueryRow(ctx, `
		SELECT user_key, metric_name, username FROM ueba_baselines
		WHERE metric_name = 'process_exec_count' AND user_key = $1`, user).
		Scan(&userKey, &metricName, &username)
	if err != nil {
		// 壊れているとこの行が存在しない。何が入ったのかを出して落とす。
		var gotUser, gotMetric string
		_ = pool.QueryRow(ctx,
			`SELECT user_key, metric_name FROM ueba_baselines WHERE user_key = 'uid'`).
			Scan(&gotUser, &gotMetric)
		t.Fatalf("user_key=%q / metric_name=%q の行がありません。"+
			"実際に入ったのは user_key=%q / metric_name=%q —— "+
			"コロンを含む利用者名が最初のコロンで割られています",
			user, "process_exec_count", gotUser, gotMetric)
	}
	if username != user {
		t.Errorf("username = %q、want %q", username, user)
	}
}

// 一括保存で 1 件が落ちても、他の行は残ること。
//
// pgx.Batch は 1 つの暗黙のトランザクションなので、1 件の失敗で全件が
// 巻き戻る。username は VARCHAR(255) なので、それより長い利用者名の 1 件が
// 混ざると一括保存は落ちる。そのときは 1 件ずつに戻して書き直し、失うのは
// その 1 件だけ（以前の 1 件ずつの保存と同じ）であること。
func TestSaveBaselinesFallsBackToRowsWhenOneRowFails(t *testing.T) {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		t.Skip("DATABASE_URL not set — skipping UEBA baseline persistence test")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Skipf("cannot connect to DATABASE_URL: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(ctx); err != nil {
		t.Skipf("DB ping failed: %v", err)
	}

	good := "ueba-batch-good"
	long := "ueba-batch-long-" + strings.Repeat("x", 300)
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, `DELETE FROM ueba_baselines WHERE user_key = ANY($1)`, []string{good, long})
	})

	d := NewStatAnomalyDetector()
	for _, v := range []float64{1, 2, 3} {
		d.UpdateBaseline(good, "process_exec_count", v)
		d.UpdateBaseline(long, "process_exec_count", v)
	}
	if err := d.SaveBaselinesToDB(pool); err != nil {
		t.Fatalf("SaveBaselinesToDB: %v", err)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM ueba_baselines WHERE user_key = $1`, good).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("正常な行が %d 行。want 1 —— 1 件の失敗で全件が巻き戻ったまま", n)
	}
}

// 133 件（検証 EC2 の実数）を 1 回の往復で保存できること。所要時間を記録する。
func TestSaveBaselinesBatchSavesManyRows(t *testing.T) {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		t.Skip("DATABASE_URL not set — skipping UEBA baseline persistence test")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Skipf("cannot connect to DATABASE_URL: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(ctx); err != nil {
		t.Skipf("DB ping failed: %v", err)
	}
	const prefix = "ueba-batch-many-"
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, `DELETE FROM ueba_baselines WHERE user_key LIKE $1`, prefix+"%")
	})
	d := NewStatAnomalyDetector()
	for i := 0; i < 133; i++ {
		d.UpdateBaseline(fmt.Sprintf("%s%03d", prefix, i), "auth_fail_count", float64(i))
	}
	start := time.Now()
	if err := d.SaveBaselinesToDB(pool); err != nil {
		t.Fatalf("SaveBaselinesToDB: %v", err)
	}
	t.Logf("133 件の保存: %v", time.Since(start))
	var n int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM ueba_baselines WHERE user_key LIKE $1`, prefix+"%").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 133 {
		t.Errorf("保存された行 = %d, want 133", n)
	}
}
