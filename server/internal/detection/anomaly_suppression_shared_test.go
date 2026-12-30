package detection

import "testing"

// 頻度異常検知器は、アラートとして落とした候補も anomaly_scores に記録します
// (後から閾値を測り直すため)。行動ベースライン画面はその表を読むので、
// **どちらの経路も同じ条件で「落とす」かどうかを判断していなければ**、
// アラートには出ないノイズが端末の異常として表示されます。実際、検証EC2 では
// SSH ログインのたびに動く update-motd-* / who / date が「異常検知」として
// 1 台あたり数万件たまっていました。
//
// この検査は、アラート化で抑制される集合と isLowBaselineNoise が一致することを
// 見張ります。saveAnomalyScore に渡す値がこの述語なので、片方だけ書き換えると
// ここが落ちます。
func TestBuildAnomalyAlertsSuppressesExactlyLowBaselineNoise(t *testing.T) {
	cases := []struct {
		name        string
		avgCount    float64
		actualCount int
	}{
		{"平均1未満・小規模: 落とす", 0.4, 5},
		{"平均1未満・境界の1つ下: 落とす", 0.9, anomalyLowBaselineMinCount - 1},
		{"平均1未満・境界ちょうど: 残す", 0.9, anomalyLowBaselineMinCount},
		{"平均1未満・大規模: 残す", 0.2, anomalyLowBaselineMinCount + 40},
		{"平均1以上・小規模: 残す", 1.0, 4},
		{"平均が十分ある: 残す", 136, 500},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			row := anomalyRow{
				agentID:     "a1",
				processName: "p",
				actualCount: c.actualCount,
				avgCount:    c.avgCount,
				stdDev:      1,
				hourOfDay:   3,
			}
			alerts, suppressed := buildAnomalyAlerts([]anomalyFinding{{row: row, zScore: 5}})

			wantSuppressed := isLowBaselineNoise(row)
			gotSuppressed := suppressed == 1 && len(alerts) == 0

			if gotSuppressed != wantSuppressed {
				t.Fatalf("アラート化の抑制と isLowBaselineNoise が食い違いました: "+
					"avg=%v actual=%d / buildAnomalyAlerts=%v isLowBaselineNoise=%v "+
					"(alerts=%d suppressed=%d)",
					c.avgCount, c.actualCount, gotSuppressed, wantSuppressed,
					len(alerts), suppressed)
			}
		})
	}
}
