package detection

import (
	"math"
	"testing"
)

const floatEps = 1e-9

func feed(d *StatAnomalyDetector, userKey, metric string, values ...float64) {
	for _, v := range values {
		d.UpdateBaseline(userKey, metric, v)
	}
}

// TestStatAnomaly_WelfordBaseline checks running mean/stddev/min/max via the
// classic [2,4,6] dataset (mean=4, sample stddev=2).
func TestStatAnomaly_WelfordBaseline(t *testing.T) {
	d := NewStatAnomalyDetector()
	feed(d, "u1", "cpu", 2, 4, 6)

	// CheckAnomaly exposes the current mean as Baseline; verify it.
	res := d.CheckAnomaly("u1", "cpu", 4)
	if math.Abs(res.Baseline-4.0) > floatEps {
		t.Errorf("mean: got %v, want 4.0", res.Baseline)
	}
	// value == mean → z 0 → not anomalous
	if res.IsAnomaly || math.Abs(res.ZScore) > floatEps {
		t.Errorf("value at mean should not be anomalous: %+v", res)
	}
}

// ★**2026-11-17 に意味が変わった。** z の段階（2/3/4σ）はそのままだが、
// その前に方向と跳ね幅の門を通る（`deviationIsWorthReporting`）。
//
// この基準値（平均 4・標準偏差 2）では跳ね幅の下限が
// `max(3×4, 4+10) = 14` なので、**4σ の点（12）より上にある。** つまりこの
// 基準値では段階を踏み分けられない —— 段階そのものは
// `anomaly_direction_and_jump_test.go` の
// `TestTheZScoreTiersAreUnchangedOnceThroughTheGate`（平均 10・標準偏差 10）で
// 固定している。ここで測るのは **z は今までどおり計算されること**と、
// **門に落ちたら異常にならないこと**。
//
// 以前この表は `{-4, -4.0, true, "critical"}` を期待していた（負方向で critical）。
// 実測で、それが UEBA 異常の 58.6% を占め、「毎分 6 回の利用者が 5 回になった」を
// critical と呼んでいたので、期待を変えた。
func TestStatAnomaly_ZScoreThresholds(t *testing.T) {
	// baseline [2,4,6] → mean=4, stddev=2。跳ね幅の下限は 14。
	cases := []struct {
		value     float64
		wantZ     float64
		wantAnom  bool
		wantSever string
	}{
		{4, 0, false, "low"},
		{8, 2.0, false, "low"},      // z=2 だが 3 倍（12）に届かない
		{10, 3.0, false, "low"},     // z=3 だが 3 倍に届かない
		{12, 4.0, false, "low"},     // 3 倍は満たすが +10 に届かない（+8）
		{14, 5.0, true, "critical"}, // 3 倍かつ +10 を満たす
		{-4, -4.0, false, "low"},    // 下向きは異常としない
	}
	for _, tc := range cases {
		d := NewStatAnomalyDetector()
		feed(d, "u", "m", 2, 4, 6)
		res := d.CheckAnomaly("u", "m", tc.value)
		if math.Abs(res.ZScore-tc.wantZ) > 1e-9 {
			t.Errorf("value %v: ZScore got %v, want %v", tc.value, res.ZScore, tc.wantZ)
		}
		if res.IsAnomaly != tc.wantAnom {
			t.Errorf("value %v: IsAnomaly got %v, want %v", tc.value, res.IsAnomaly, tc.wantAnom)
		}
		if res.Severity != tc.wantSever {
			t.Errorf("value %v: Severity got %q, want %q", tc.value, res.Severity, tc.wantSever)
		}
	}
}

func TestStatAnomaly_InsufficientSamples(t *testing.T) {
	d := NewStatAnomalyDetector()
	feed(d, "u", "m", 100, 100) // only 2 samples (< 3)
	res := d.CheckAnomaly("u", "m", 9999)
	if res.IsAnomaly {
		t.Error("with < 3 samples no anomaly should be reported")
	}
	if res.ZScore != 0 || res.Baseline != 0 {
		t.Errorf("insufficient-sample result should be zero-valued: %+v", res)
	}
}

func TestStatAnomaly_UnknownKey(t *testing.T) {
	d := NewStatAnomalyDetector()
	res := d.CheckAnomaly("nobody", "nothing", 42)
	if res.IsAnomaly {
		t.Error("unknown baseline must not be anomalous")
	}
	if res.MetricName != "nothing" || res.Actual != 42 {
		t.Errorf("result metadata should still be populated: %+v", res)
	}
}

// TestStatAnomaly_ZeroVariance documents the behaviour when all samples are
// identical: a higher value is capped at z=5, an equal or LOWER value is not
// flagged.
//
// ★**2026-11-17**: 分散 0 でも跳ね幅の下限は通す。以前は `6`（+1 件）で
// critical になっていた —— 分散 0 の指標はこの艦隊に実在し
// （`ec2-user` の `dns_query_count` は毎分ちょうど 6 回）、+1 件で critical を
// 出すとそれだけで週 100 件規模になる。
func TestStatAnomaly_ZeroVariance(t *testing.T) {
	d := NewStatAnomalyDetector()
	feed(d, "u", "m", 5, 5, 5) // stddev 0

	// +1 件では 3 倍（15）に届かない。z は 5 に当たるが異常にはしない。
	plus1 := d.CheckAnomaly("u", "m", 6)
	if plus1.IsAnomaly {
		t.Errorf("分散 0 の基準値に +1 件で異常としている: %+v", plus1)
	}
	if plus1.ZScore != 5.0 {
		t.Errorf("分散 0 のときの z の当て方が変わっている: %+v", plus1)
	}

	// 3 倍かつ +10 を満たせば、今までどおり critical。
	high := d.CheckAnomaly("u", "m", 50)
	if !high.IsAnomaly || high.Severity != "critical" || high.ZScore != 5.0 {
		t.Errorf("higher value over zero-variance baseline should be critical z=5: %+v", high)
	}

	eq := d.CheckAnomaly("u", "m", 5)
	if eq.IsAnomaly {
		t.Errorf("equal value should not be anomalous: %+v", eq)
	}
	low := d.CheckAnomaly("u", "m", 4)
	if low.IsAnomaly {
		t.Errorf("lower value over zero-variance baseline is not flagged: %+v", low)
	}
}

// TestStatAnomaly_KeysAreIsolated ensures user+metric baselines don't leak.
func TestStatAnomaly_KeysAreIsolated(t *testing.T) {
	d := NewStatAnomalyDetector()
	feed(d, "u1", "cpu", 2, 4, 6)       // mean 4
	feed(d, "u2", "cpu", 100, 100, 100) // mean 100
	feed(d, "u1", "mem", 0, 0, 0)       // mean 0

	if r := d.CheckAnomaly("u1", "cpu", 4); math.Abs(r.Baseline-4) > floatEps {
		t.Errorf("u1/cpu baseline leaked: %+v", r)
	}
	if r := d.CheckAnomaly("u2", "cpu", 100); math.Abs(r.Baseline-100) > floatEps {
		t.Errorf("u2/cpu baseline leaked: %+v", r)
	}
	// u1/cpu value 100 should be wildly anomalous, proving it did not absorb u2's data.
	if r := d.CheckAnomaly("u1", "cpu", 100); !r.IsAnomaly {
		t.Errorf("u1/cpu should flag 100 as anomalous: %+v", r)
	}
}

func TestStatAnomaly_BaselineKey(t *testing.T) {
	if got := baselineKey("alice", "logins"); got != "alice:logins" {
		t.Errorf("baselineKey: got %q, want alice:logins", got)
	}
}

// TestAnomalyDetector_CalcZScore covers the DB-backed detector's pure z-score helper.
func TestAnomalyDetector_CalcZScore(t *testing.T) {
	d := &AnomalyDetector{}
	if z := d.calcZScore(10, 4, 2); math.Abs(z-3.0) > floatEps {
		t.Errorf("(10-4)/2 should be 3.0, got %v", z)
	}
	if z := d.calcZScore(0, 4, 2); math.Abs(z-(-2.0)) > floatEps {
		t.Errorf("(0-4)/2 should be -2.0, got %v", z)
	}
	// Zero stddev, slightly higher value → NOT flagged.
	//
	// **この期待は反転させました。** 以前はゼロ分散で actual > avg なら無条件に
	// zScoreThreshold+1 を返していたので、5 回が 9 回になっただけで発報しました。
	// ばらつきが観測されていないのは「揺れない」ではなく「まだ揺れが出ていない」
	// ことが多く、実機では通常プロセスを毎時 異常として報告し続けていました
	// （sh / ps / pgrep が 24 時間で 920 件）。いまは標準偏差に √平均 を下限として
	// 敷くので、5 → 9 は z≈1.8 に収まります。
	if z := d.calcZScore(9, 5, 0); z > zScoreThreshold {
		t.Errorf("zero-variance で少し増えただけでは発報しないこと: got %v", z)
	}
	// ただし桁違いに増えたら、ゼロ分散でも捕まえること。
	if z := d.calcZScore(50, 5, 0); z <= zScoreThreshold {
		t.Errorf("zero-variance でも大きな急増は発報すること: got %v", z)
	}
	// Zero stddev, equal value → 0.
	if z := d.calcZScore(5, 5, 0); z != 0 {
		t.Errorf("zero-variance equal value should be 0, got %v", z)
	}
	// 下振れは発報しないこと。
	//
	// 以前はここを「ちょうど 0」で見ていました。いまは実測が平均を下回った分だけ
	// 負の z が出ます（統計的にはそちらが正しく、呼び出し側は z > 閾値 でしか
	// 発報しないので挙動は変わりません）。**見るべきは「発報しないこと」**です。
	if z := d.calcZScore(3, 5, 0); z > zScoreThreshold {
		t.Errorf("zero-variance lower value should not fire, got %v", z)
	}
}
