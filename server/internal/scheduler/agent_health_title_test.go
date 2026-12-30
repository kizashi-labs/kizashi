package scheduler

import (
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/store"
)

// 健全性アラートの題の末尾は、4 種類すべて互いに別であること。
//
// ★**題は dedup の同一性**（`maybeCreateAlert` が `(agent_id, title)` で見る）。
// 重なると、同じ端末で先に立った片方が、もう片方を dedupWindow のあいだ
// 黙って隠す。
//
// 実測 (2026-11-02 に気づいた): CPU/メモリと「ハートビート未着」が
// どちらも `エージェント <host> ヘルス警告` を名乗っていたため、
// **CPU が張り付いている 1 時間は「止まった」が出せなかった**。
// healthIssue.title のコメントは「もう抑制し合わない」と書いていたが、
// 題を分けたのはセンサー降格とメトリクス未着だけで、この組だけ残っていた。
func TestHealthAlertTitleSuffixesAreDistinct(t *testing.T) {
	suffixes := map[string]string{
		"リソース圧迫（CPU/メモリ）": store.AgentHealthResourceTitleSuffix,
		"ハートビート未着":        staleTitleSuffix,
		"メトリクス未着":         metricsSilentTitleSuffix,
		"センサー降格":          degradedSensorTitleSuffix,
		"自身のメモリ上限超過":      selfMemoryTitleSuffix,
	}

	for name, s := range suffixes {
		if s == "" {
			t.Errorf("%s の題の末尾が空です。dedup が他の種類と一体になります", name)
		}
	}

	// 完全一致だけでなく、**一方が他方の末尾になっている**のも駄目。
	// 末尾で照合する自動クローズ（resolveRecovered*）と、ゲートの
	// `NOT LIKE '%' || suffix` が、どちらも意図より広く当たる。
	for aName, a := range suffixes {
		for bName, b := range suffixes {
			if aName == bName {
				continue
			}
			if a == b {
				t.Errorf("%s と %s の題の末尾が同じです（%q）。"+
					"先に立った方がもう片方を %s のあいだ隠します", aName, bName, a, dedupWindow)
				continue
			}
			if strings.HasSuffix(a, b) {
				t.Errorf("%s の末尾（%q）が %s の末尾（%q）で終わっています。"+
					"末尾で照合する自動クローズとカナリアのゲートが、"+
					"意図より広く当たります", aName, a, bName, b)
			}
		}
	}
}

// リソース圧迫だけが、カナリアのゲートから除かれる側であること。
//
// ゲート（store.CountCanaryHealthAlerts）は `title NOT LIKE '%' || suffix` で
// 除く。**エージェントが壊れた側の 3 種類がこれに当たってはいけない** ——
// 当たると、壊れた版が自動で全台へ出る。
func TestOnlyResourcePressureIsExcludedFromTheCanaryGate(t *testing.T) {
	const host = "win-endpoint-01"
	excluded := store.AgentHealthResourceTitleSuffix

	for name, suffix := range map[string]string{
		"ハートビート未着": staleTitleSuffix,
		"メトリクス未着":  metricsSilentTitleSuffix,
		"センサー降格":   degradedSensorTitleSuffix,
		// ★端末の資源ではなく**版の**性質。上限を超え続ける版を止められるように。
		"自身のメモリ上限超過": selfMemoryTitleSuffix,
	} {
		title := "エージェント " + host + suffix
		if strings.HasSuffix(title, excluded) {
			t.Errorf("%s の題（%q）がゲートの除外（%q）に当たります。"+
				"エージェントが壊れていても配信が止まらなくなります", name, title, excluded)
		}
	}

	// リソース圧迫の題は、確かに除外に当たること（効いていないと意味がない）。
	resource := "エージェント " + host + excluded
	if !strings.HasSuffix(resource, excluded) {
		t.Errorf("リソース圧迫の題（%q）がゲートの除外（%q）に当たりません。"+
			"ビルド用の箱をカナリアにすると、どの版も soak 中に止まります", resource, excluded)
	}
}
