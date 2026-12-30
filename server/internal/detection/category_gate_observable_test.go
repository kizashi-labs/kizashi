package detection

import (
	"os"
	"strings"
	"sync"
	"testing"

	dto "github.com/prometheus/client_model/go"

	"github.com/edr-platform/server/internal/metrics"

	"github.com/edr-platform/server/internal/srcscan"
)

// resetCategoryGate は、覚えているカテゴリゲートの設定を捨てて環境変数を読み直させる。
// 試験が終わったらもう一度捨てる。
//
// 戻さないと、ゲートを OFF にした試験より後ろの試験が、同じプロセスの中で**全部 OFF の
// まま**動く（既定は ON）。実測 (2026-12-27): 種別の無いイベントを渡していた
// TestBuiltinSigmaMatchHasNoRuleID が、全体の実行では通り、単独では落ちていた。
func resetCategoryGate(t *testing.T) {
	t.Helper()
	reset := func() {
		categoryGateOnce = sync.Once{}
		categoryGateOn = false
	}
	reset()
	t.Cleanup(reset)
}

// カテゴリゲートの設定が、外から観測できること。
//
// **「有効にしたつもり」を検出できるようにするための検査です。**
//
// 2026-09-02 に実際に起きました: 検証環境でゲートを有効化した 3 時間 40 分後、
// 別のデプロイが .env を書き換えて api を再作成し、スイッチが空に戻りました。
// **エラーもログも指標も出ないので、13 時間気付きませんでした。** その間の
// 前後比較は「大半が OFF の期間」を含んでおり、判定に使えないものでした。
//
// 弾いた件数 (SigmaCategoryGated) では代わりになりません。不一致が起きて
// いないときも 0 なので、**設定が OFF なのか不一致が無いのかを区別できません。**
func TestCategoryGateSettingIsExposed(t *testing.T) {
	for _, tc := range []struct {
		env  string
		want float64
	}{
		{"1", 1},
		{"", 1}, // 既定は ON（2026-12-05 から）
		{"0", 0},
	} {
		t.Setenv(categoryGateEnvVar, tc.env)
		// 製品と同じ経路を通す。ここで gauge を自分でセットして読み返すと、
		// 「常に 0 を報告する」変異が生き残る（実際に一度そう書いて殺せなかった）。
		resetCategoryGate(t)
		recordCategoryGateSetting()

		var m dto.Metric
		if err := metrics.SigmaCategoryGateEnabled.Write(&m); err != nil {
			t.Fatalf("gauge を読めません: %v", err)
		}
		if got := m.GetGauge().GetValue(); got != tc.want {
			t.Errorf("%s=%q のとき gauge=%v、期待 %v。"+
				"**設定が外から見えないと、デプロイで黙って戻ったことに気付けません**",
				categoryGateEnvVar, tc.env, got, tc.want)
		}
	}
}

// 起動経路が設定を必ず記録すること。
//
// Start は JetStream と core NATS の 2 経路に分岐しますが、**分岐前に**
// 記録しなければ、フォールバックしたときだけ設定が見えなくなります。
// 「JetStream が使えないときだけ観測できない」は、いちばん知りたいときに
// 見えないということです。
func TestGateSettingIsRecordedBeforeTransportBranch(t *testing.T) {
	src, err := os.ReadFile("alert_pipeline.go")
	if err != nil {
		t.Fatalf("alert_pipeline.go を読めません: %v", err)
	}
	body := srcscan.Code(src)

	i := strings.Index(body, "func (p *AlertPipeline) Start(ctx context.Context) error {")
	if i < 0 {
		t.Fatal("Start が見つかりません。**走査が届いていない緑**です")
	}
	// 最初のフォールバック（core NATS への分岐）まで。
	rest := body[i:]
	j := strings.Index(rest, "return p.startCoreNATS(ctx)")
	if j < 0 {
		t.Fatal("core NATS へのフォールバックが見つかりません。" +
			"経路が変わったならこの検査も一緒に直すこと")
	}
	head := rest[:j]

	if !strings.Contains(head, "recordCategoryGateSetting") {
		t.Error("Start が、経路の分岐より前に recordCategoryGateSetting を呼んで" +
			"いません。**core NATS にフォールバックしたときだけ設定が見えなくなります** —— " +
			"いちばん知りたいときに見えないということです")
	}
}
