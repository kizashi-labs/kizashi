package detection

import (
	"math"
	"testing"
)

// feedBaseline は Welford の基準値を、平均と標準偏差が狙った値になるように作る。
//
// ★**真似の分布を作らない。** 検知器は観測値から自分で平均と標準偏差を出すので、
// 試験も同じ道を通す（[[feedback_test_fixture_must_copy_real_event]]）。
// mean ± sd を同数ずつ入れると、平均は mean、標本標準偏差はほぼ sd になる。
func feedBaseline(t *testing.T, d *StatAnomalyDetector, user, metric, _ string, mean, sd float64, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if i%2 == 0 {
			d.UpdateBaseline(user, metric, mean+sd)
		} else {
			d.UpdateBaseline(user, metric, mean-sd)
		}
	}
	b := d.baselines[baselineKey(user, metric)]
	if b == nil {
		t.Fatalf("基準値が作られていない")
	}
	if math.Abs(b.Mean-mean) > 0.5 {
		t.Fatalf("平均 %.2f、狙いは %.2f", b.Mean, mean)
	}
	if sd > 0 && math.Abs(b.StdDev-sd)/sd > 0.1 {
		t.Fatalf("標準偏差 %.2f、狙いは %.2f", b.StdDev, sd)
	}
}

// ★**「普段より静か」を critical と呼んでいた。**
//
// 実測 (2026-11-17、検証 EC2、7 日): `ec2-user` の `dns_query_count` は
// 平均 6.0・標準偏差 0.2 で、p50 から最大まですべて 6 ——「毎分ちょうど 6 回」の
// 利用者である。1 回だけ 5 回になった窓が z = −5 で critical になり、
// **7 日で 147 件**出ていた。30 日で見ると UEBA 異常 10,144 件のうち
// 5,941 件（58.6%）が負の z だった。
func TestAQuieterMinuteIsNotAnAnomaly(t *testing.T) {
	d := NewStatAnomalyDetector()
	feedBaseline(t, d, "ec2-user", "dns_query_count", "", 6.0, 0.2, 400)

	r := d.CheckAnomaly("ec2-user", "dns_query_count", 5)
	if r.IsAnomaly {
		t.Errorf("毎分 6 回の利用者が 5 回になったのを異常としている "+
			"(z=%.2f severity=%s)", r.ZScore, r.Severity)
	}
	if r.Severity == "critical" {
		t.Errorf("severity=critical になっている (z=%.2f)", r.ZScore)
	}
	// z 自体は記録する（画面で「どれだけ外れたか」を見せるため）。
	if r.ZScore >= 0 {
		t.Errorf("下向きなのに z=%.2f が負でない", r.ZScore)
	}
}

// ★**下向きは、どんな外れ方でも異常にしない。**
//
// 実装には方向の条件が**書かれていない** —— 下向き（値 < 平均、件数の平均は正）は
// 必ず相対の下限（平均の 3 倍）にも引っかかるので、方向の行は到達不能だった
// （変異で分かった。消しても振る舞いが 1 つも変わらない）。だから**実装の行では
// なく振る舞いを固定する**: 下限を緩める変更をしたら、この検査が落ちる。
//
// 値は検証 EC2 の実測の平均から取っている。
func TestDownwardDeviationsAreNeverAnomalies(t *testing.T) {
	cases := []struct {
		name            string
		mean, sd, value float64
	}{
		{"毎分 6 回が 5 回（ec2-user / dns_query）", 6.0, 0.2, 5},
		{"毎分 6 回が 0 回", 6.0, 0.2, 0},
		{"平均 91.7 が 1 件（root / process_exec）", 91.7, 168.2, 1},
		{"平均 191 が 0 件（root / file_op）", 191.0, 628.3, 0},
		{"平均 17.9 が 2 件（nobody / process_exec）", 17.9, 4.5, 2},
	}
	for _, c := range cases {
		d := NewStatAnomalyDetector()
		feedBaseline(t, d, "u", "process_exec_count", "", c.mean, c.sd, 400)
		r := d.CheckAnomaly("u", "process_exec_count", c.value)
		if r.IsAnomaly {
			t.Errorf("%s: 下向きの逸脱を異常としている (z=%.2f severity=%s)",
				c.name, r.ZScore, r.Severity)
		}
		if r.Severity == "critical" || r.Severity == "high" || r.Severity == "medium" {
			t.Errorf("%s: severity=%s が付いている (z=%.2f)", c.name, r.Severity, r.ZScore)
		}
	}
}

// ★**上向きでも、絶対量として小さい跳ねは異常としない。**
//
// 実測: `nobody` の `process_exec_count` は平均 17.9・標準偏差 4.5 なので、
// 37 件で z = 4.2（critical）になる。毎分 18 件が 37 件になっただけである。
// この門で 7 日 143 件 → 6 件になった。
func TestASmallJumpIsNotCriticalEvenAtFourSigma(t *testing.T) {
	d := NewStatAnomalyDetector()
	feedBaseline(t, d, "nobody", "process_exec_count", "", 17.9, 4.5, 400)

	r := d.CheckAnomaly("nobody", "process_exec_count", 37)
	if z := r.ZScore; z < 4.0 {
		t.Fatalf("この試験の前提が崩れている: z=%.2f（4 を超えるはずの値）", z)
	}
	if r.IsAnomaly {
		t.Errorf("基準値の 3 倍に届かない跳ねを異常としている "+
			"(値 37 / 平均 %.1f / z=%.2f / severity=%s)", r.Baseline, r.ZScore, r.Severity)
	}
}

// ★**本物の跳ねは今までどおり critical。**
//
// 「0 件になった」と「見張りを殺した」は同じ見た目になるので、同じ条件で
// 両方を測る。実測: `root` の `process_exec_count` は平均 91.7・標準偏差 168.2 で、
// 最大 9,600 件の窓があった。R3 でもこの 155 件は残る。
func TestARealBurstIsStillCritical(t *testing.T) {
	d := NewStatAnomalyDetector()
	feedBaseline(t, d, "root", "process_exec_count", "", 91.7, 168.2, 400)

	r := d.CheckAnomaly("root", "process_exec_count", 9600)
	if !r.IsAnomaly {
		t.Fatalf("本物のバーストを落としている (z=%.2f severity=%s)", r.ZScore, r.Severity)
	}
	if r.Severity != "critical" {
		t.Errorf("severity=%s、critical のはず (z=%.2f)", r.Severity, r.ZScore)
	}
}

// 跳ね幅の下限は**両方**要る。片方だけにすると、片方の失敗が戻ってくる。
//
//	相対だけ   基準値が小さい指標（毎分 1〜2 件）が些細な差で鳴る
//	絶対だけ   基準値が大きい指標（毎分 200 件）の倍増を見落とす
func TestBothJumpFloorsAreRequired(t *testing.T) {
	cases := []struct {
		name            string
		mean, sd, value float64
		want            bool
		why             string
	}{
		{
			name: "相対は足りるが絶対が足りない", mean: 1.2, sd: 0.1, value: 6, want: false,
			why: "毎分 1.2 件が 6 件になっただけ。倍率は 5 倍だが +4.8 件しかない",
		},
		{
			name: "絶対は足りるが相対が足りない", mean: 200, sd: 10, value: 260, want: false,
			why: "+60 件だが 1.3 倍。毎分 200 件の仕事では珍しくない",
		},
		{
			name: "両方足りる", mean: 10, sd: 2, value: 40, want: true,
			why: "4 倍かつ +30 件",
		},
		{
			name: "境界ちょうど（3 倍かつ +10）", mean: 5, sd: 0.5, value: 15, want: true,
			why: "ちょうど 3 倍、ちょうど +10",
		},
	}
	for _, c := range cases {
		d := NewStatAnomalyDetector()
		feedBaseline(t, d, "u", "process_exec_count", "", c.mean, c.sd, 400)
		r := d.CheckAnomaly("u", "process_exec_count", c.value)
		if r.IsAnomaly != c.want {
			t.Errorf("%s: IsAnomaly=%v、期待 %v（%s。z=%.2f severity=%s）",
				c.name, r.IsAnomaly, c.want, c.why, r.ZScore, r.Severity)
		}
	}
}

// z の段階は変えていない。門を通ったあとは 2/3/4σ のまま。
//
// ★**境界ちょうどの値を使わない。** 標本標準偏差は `n-1` で割るので、
// 狙った sd より僅かに大きくなる（平均 10・sd 10・標本 400 で 10.0125）。
// 最初の版は z = 2.0 / 3.0 / 4.0 を狙って 30 / 40 / 50 を入れ、**3 件とも
// 1 段下に落ちた**（z=1.997 など）。段階の境界を測りたいのではなく「段階が
// 残っていること」を測りたいので、実際の基準値から余裕を持った値を作る。
func TestTheZScoreTiersAreUnchangedOnceThroughTheGate(t *testing.T) {
	// 平均 10・標準偏差 10 なら、門（3 倍かつ +10 → 30 以上）を通る値で
	// medium / high / critical を作れる。
	cases := []struct {
		z    float64
		want string
	}{
		{2.2, "medium"},
		{3.2, "high"},
		{4.2, "critical"},
	}
	for _, c := range cases {
		d := NewStatAnomalyDetector()
		feedBaseline(t, d, "u", "file_op_count", "", 10, 10, 400)
		b := d.baselines[baselineKey("u", "file_op_count")]
		value := b.Mean + c.z*b.StdDev
		r := d.CheckAnomaly("u", "file_op_count", value)
		if r.Severity != c.want {
			t.Errorf("z=%.1f（値 %.2f）: severity=%s、期待 %s (実際の z=%.2f)",
				c.z, value, r.Severity, c.want, r.ZScore)
		}
		if !r.IsAnomaly {
			t.Errorf("z=%.1f（値 %.2f）: 異常として扱われていない (実際の z=%.2f)",
				c.z, value, r.ZScore)
		}
	}
}

// 標本が足りないときは今までどおり何も言わない（基準値が無いのと同じ）。
func TestTooFewSamplesStillReportsNothing(t *testing.T) {
	d := NewStatAnomalyDetector()
	d.UpdateBaseline("u", "process_exec_count", 1)
	d.UpdateBaseline("u", "process_exec_count", 1)
	r := d.CheckAnomaly("u", "process_exec_count", 10000)
	if r.IsAnomaly {
		t.Errorf("標本 2 件で異常と言っている (z=%.2f)", r.ZScore)
	}
}

// 分散 0 の指標（毎分まったく同じ件数）。上向きなら z=5 を当てる既存の経路が、
// 跳ね幅の門をちゃんと通ること／通らないことを固定する。
func TestZeroVarianceStillNeedsTheJump(t *testing.T) {
	d := NewStatAnomalyDetector()
	for i := 0; i < 400; i++ {
		d.UpdateBaseline("u", "dns_query_count", 6)
	}
	// 7 件では 3 倍に届かない。
	if r := d.CheckAnomaly("u", "dns_query_count", 7); r.IsAnomaly {
		t.Errorf("分散 0 の指標が +1 件で異常になっている (z=%.2f)", r.ZScore)
	}
	// 60 件なら 10 倍かつ +54 件。
	if r := d.CheckAnomaly("u", "dns_query_count", 60); !r.IsAnomaly {
		t.Errorf("分散 0 の指標の 10 倍を落としている (z=%.2f)", r.ZScore)
	}
}
