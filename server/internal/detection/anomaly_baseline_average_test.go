package detection

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// ベースラインの平均は、日数ではなく実行回数の平均であること。
//
// **`COUNT(*) / 7` は平均実行回数ではありません。** UpdateBaselines の内側は
// (端末, プロセス, 時刻, 日) ごとに 1 行なので、外側の COUNT(*) は「その時間帯に
// 記録のあった日数」（最大 7）です。それを 7 で割ると、**avg_count は構造上
// ぜったいに 1 を超えません。**
//
// 検証EC2 の実測: process_baselines 36,295 行すべてが 0.143〜0.857（= 日数/7）、
// 平均 0.230。実際の平均実行回数は 136 回。z = (実測 - 平均) / 標準偏差 の平均が
// 常に ~0 なので、**毎時何十回も動く通常プロセスは必ず異常判定される。**
// `sh` `ps` `pgrep` `getent` `snap` `wget` `kworker/dying` が 24 時間で 920 件。
//
// **見えなかった理由も記録しておく。** この検知器の書き込みは migration 453 以降
// RLS に拒まれていて、アラートが 1 件も保存されていなかった（PR #897 で解消）。
// 塞がっていた口が開いて初めて出てきた。**塞がっている間、この誤検知は
// 「起きていない」ように見えていた。**
func TestBaselineAverageIsPerExecutionNotPerDay(t *testing.T) {
	src := updateBaselinesSQL(t)

	if regexp.MustCompile(`COUNT\(\*\)\s*::FLOAT\s*/`).MatchString(src) {
		t.Error("avg_count を COUNT(*) / 日数 で出しています。" +
			"COUNT(*) はここでは「記録のあった日数」なので、avg_count が 1 を超えられません。" +
			"AVG(daily_count) を使ってください")
	}
	if !strings.Contains(src, "AVG(daily_count)") {
		t.Error("avg_count が AVG(daily_count) になっていません。" +
			"平均実行回数でないベースラインは、通常プロセスを毎時 異常として報告します")
	}
	if !strings.Contains(src, "SUM(daily_count)") {
		t.Error("exec_count が SUM(daily_count) になっていません。" +
			"列名は実行回数を指しますが、COUNT(*) では日数が入ります")
	}
}

// updateBaselinesSQL は UpdateBaselines のクエリ本文を返す。
func updateBaselinesSQL(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("anomaly.go")
	if err != nil {
		t.Fatalf("anomaly.go を読めません: %v", err)
	}
	src := srcscan.Code(b)
	i := strings.Index(src, "func (d *AnomalyDetector) UpdateBaselines(")
	if i < 0 {
		t.Fatal("UpdateBaselines が見つかりません。走査が届いていません")
	}
	j := strings.Index(src[i:], "\n}\n")
	if j < 0 {
		t.Fatal("UpdateBaselines の終端が見つかりません")
	}
	return src[i : i+j]
}

// 標準偏差の下限。「ばらつきが無い」を「1 回でも増えたら異常」にしないこと。
func TestCalcZScoreFloorsStdDevAtPoissonSpread(t *testing.T) {
	d := &AnomalyDetector{}

	tests := []struct {
		name            string
		actual, avg, sd float64
		wantFire        bool // z > zScoreThreshold か
	}{
		// 以前はここが「std_dev==0 かつ actual>avg なら必ず発報」だった。
		{"ばらつき0で1回多いだけ", 137, 136, 0, false},
		{"ばらつき0で桁違いに多い", 500, 136, 0, true},
		{"平均1未満でも1回では出さない", 2, 0.5, 0, false},
		{"観測されたばらつきが大きければそちらを使う", 200, 136, 100, false},
		{"実測が平均より少ない", 10, 136, 0, false},
		{"平均ちょうど", 136, 136, 0, false},
		// ポアソン下限 √136 ≈ 11.66。136 + 3*11.66 ≈ 171 が境目。
		{"下限ぎりぎり手前", 170, 136, 0, false},
		{"下限を超える", 180, 136, 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			z := d.calcZScore(tt.actual, tt.avg, tt.sd)
			if got := z > zScoreThreshold; got != tt.wantFire {
				t.Errorf("calcZScore(%v, %v, %v) = %v — 発報 %v、期待 %v",
					tt.actual, tt.avg, tt.sd, z, got, tt.wantFire)
			}
		})
	}
}

// **鈍らせすぎていないこと。** 誤検知を消すために、本物まで消していないか。
func TestCalcZScoreStillCatchesRealSpikes(t *testing.T) {
	d := &AnomalyDetector{}
	for _, c := range []struct {
		name            string
		actual, avg, sd float64
	}{
		{"平常5回のプロセスが100回", 100, 5, 1},
		{"平常0回に近いプロセスが50回", 50, 0.2, 0},
		{"平常136回が10倍", 1360, 136, 20},
	} {
		t.Run(c.name, func(t *testing.T) {
			if z := d.calcZScore(c.actual, c.avg, c.sd); z <= zScoreThreshold {
				t.Errorf("calcZScore(%v, %v, %v) = %v — 実害のある急増を見逃しています",
					c.actual, c.avg, c.sd, z)
			}
		})
	}
}
