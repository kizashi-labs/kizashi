package detection

import (
	"sync"
	"testing"

	"github.com/edr-platform/server/internal/metrics"
)

// 弾いた一致を、**どのイベント種別で**弾いたかまで記録すること。
//
// **これは診断のための検査です。** 弾いた一致は Debug でしか記録されず、本番
// では Debug を出しません。ラベルが無いと「新しいルールが弾かれ始めた。それは
// 正しい判断か？」に答えるのに、イベント側から逆算するしかありません。
//
// 実際に起きました (2026-09-02): 有効化から 3 時間で、監査した 4 件に無い
// "Unsigned DLL Loaded by Windows Utility" が弾かれ始め、どの種別に当たったのか
// を events テーブルから逆算する必要がありました。結論は「process イベントで
// 除外条件が空振りしていただけ＝弾いて正しい」でしたが、確かめるのに手間が
// かかりました。
func TestGatedMetricRecordsEventType(t *testing.T) {
	const rule = `
title: Gated Metric Label Test Rule
logsource:
  category: process_creation
detection:
  selection:
    Image|endswith: '\svchost.exe'
  condition: selection
level: medium
`
	const title = "Gated Metric Label Test Rule"

	t.Setenv(categoryGateEnvVar, "1")
	categoryGateOnce = sync.Once{}
	categoryGateOn = false
	defer func() {
		categoryGateOnce = sync.Once{}
		categoryGateOn = false
	}()

	e := NewSigmaEvaluator()
	if err := e.LoadRule(rule); err != nil {
		t.Fatalf("テスト用ルールを読み込めません: %v", err)
	}

	before := counterValue(metrics.SigmaCategoryGated.WithLabelValues(title, "image_load"))

	got := e.EvaluateEvent(map[string]interface{}{
		"type":  "image_load",
		"Image": `C:\Windows\System32\svchost.exe`,
	})
	if len(got) != 0 {
		t.Fatalf("ゲート ON なのに弾いていません (%d 件)。"+
			"**前提が崩れているので、この検査は何も証明しません**", len(got))
	}

	after := counterValue(metrics.SigmaCategoryGated.WithLabelValues(title, "image_load"))
	if after != before+1 {
		t.Errorf("event_type=image_load での計上がありません (%.0f -> %.0f)。"+
			"ラベルが無いと、弾いた判断が正しいかを指標だけでは追えません", before, after)
	}

	// 別の種別に計上していないこと（ラベルを固定値で埋めていないかの確認）。
	if v := counterValue(metrics.SigmaCategoryGated.WithLabelValues(title, "process")); v != 0 {
		t.Errorf("当たっていない種別 process に %.0f 件計上されています。"+
			"ラベルが実際のイベント種別を運んでいません", v)
	}
}
