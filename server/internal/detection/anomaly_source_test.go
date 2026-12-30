package detection

import (
	"context"
	"testing"

	"github.com/edr-platform/server/internal/ml"
)

// alerts.anomaly_score には書き手が 2 人いて、同じ 0–1 の列に別の意味を入れる。
// どちらの意味かを列に書かないと、読み手（UEBA ボード）は区別できない。
//
// 実際に検証環境で起きていたこと: 上位端末のバーが 100% で、その 1.0 は
// UEBA の行動リスクではなく「apt-config を 22 件実行した」という実行頻度
// z スコアの上限値だった。スコアを押すところと由来を書くところが離れている
// ので、片方だけ足す/直す事故が起きる。ここで両方を縛る。

// 頻度異常検知器が押すスコアには zscore の由来が付く。
func TestFrequencyAnomalyAlertCarriesZScoreSource(t *testing.T) {
	findings := []anomalyFinding{{
		row: anomalyRow{
			agentID:     "11111111-1111-1111-1111-111111111111",
			processName: "apt-config",
			hourOfDay:   3,
			actualCount: 22,
			avgCount:    5,
			stdDev:      0.5,
		},
		zScore: 42, // 上限に張り付く大きさ。normalizeZScore は 1.0 を返す。
	}}

	alerts, _ := buildAnomalyAlerts(findings)
	if len(alerts) != 1 {
		t.Fatalf("アラートが %d 件でした（1 件を期待）", len(alerts))
	}
	a := alerts[0]
	if a.AnomalyScore <= 0 {
		t.Fatalf("スコアが %v でした。この経路はスコアを押すはずです", a.AnomalyScore)
	}
	if a.AnomalySource != AnomalySourceZScore {
		t.Errorf("由来が %q でした（%q を期待）。"+
			"由来が空だと UEBA ボードがこの 1.0 を「行動リスク 100%%」として描きます",
			a.AnomalySource, AnomalySourceZScore)
	}
}

// UEBA の累積リスクを押すところには ueba の由来が付く。
func TestUEBAEnrichmentCarriesUEBASource(t *testing.T) {
	e := &Engine{behavioral: ml.NewBehavioralEngine()}
	// UEBAAnomalyThreshold は 0 のまま = 単独アラートは出さない（保存先が無い）。

	alert := &StoredAlert{
		AgentID:   "22222222-2222-2222-2222-222222222222",
		Title:     "権限昇格の疑い",
		MITRETech: "T1068",
	}
	e.enrichAnomalyScore(context.Background(), alert)

	if alert.AnomalyScore <= 0 {
		t.Fatalf("スコアが %v でした。UEBA が動いていません", alert.AnomalyScore)
	}
	if alert.AnomalySource != AnomalySourceUEBA {
		t.Errorf("由来が %q でした（%q を期待）", alert.AnomalySource, AnomalySourceUEBA)
	}
}

// 由来の語彙は 2 つだけ。増やすなら store の INSERT と
// AnomalousAgentsBoard の FILTER も同時に見直すこと（片方だけ増えると、
// 新しい由来のスコアが黙って集計から落ちる）。
func TestAnomalySourceVocabulary(t *testing.T) {
	if AnomalySourceUEBA != "ueba" || AnomalySourceZScore != "zscore" {
		t.Fatalf("由来の語彙が変わりました: %q / %q。"+
			"migration 473 のコメントと agents.go の FILTER も直してください",
			AnomalySourceUEBA, AnomalySourceZScore)
	}
}
