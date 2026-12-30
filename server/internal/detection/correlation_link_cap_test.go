package detection

import "testing"

// **生涯上限が無いと、開いたままの相関ケースは際限なく子を吸収する。**
//
// maxLinkedAlertsPerRun は 1 回の走行しか縛らない。相関ケースは 5 分ごとに
// 更新され、その端末が鳴り続ける限り開いたままなので、走行ごとのバッチの
// 和は上限を持たない。実測では 1 件のインシデントに 85,265 件が紐付き、
// インシデント詳細 API が使えなくなった。
//
// boundLinkBatch は純粋関数なので、DB 無しでここを固定できる。
func TestBoundLinkBatch(t *testing.T) {
	ids := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = "a"
		}
		return out
	}

	cases := []struct {
		name   string
		batch  int
		linked int
		want   int
	}{
		{"空きが十分あればそのまま通す", 10, 0, 10},
		{"上限ちょうどまでは通す", 1, maxLinkedAlertsPerIncident - 1, 1},
		{"残りに収まる分だけ切り詰める", 10, maxLinkedAlertsPerIncident - 3, 3},
		{"上限に達したら 1 件も通さない", 10, maxLinkedAlertsPerIncident, 0},
		{"上限を超えていても負の長さにしない", 10, maxLinkedAlertsPerIncident + 500, 0},
		{"1 回の走行だけで上限を超える場合も切る", maxLinkedAlertsPerIncident + 200, 0, maxLinkedAlertsPerIncident},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := boundLinkBatch(ids(tc.batch), tc.linked)
			if len(got) != tc.want {
				t.Errorf("boundLinkBatch(%d件, linked=%d) = %d件, want %d件",
					tc.batch, tc.linked, len(got), tc.want)
			}
		})
	}
}

// 上限そのものが緩められたら気づけるようにしておく。**この数字は
// 「アナリストが辿る価値のある件数」であって、実際の発生量ではない**
// （実量はインシデントの説明文と correlation_groups.alert_count が持つ）。
func TestLinkCapIsBounded(t *testing.T) {
	if maxLinkedAlertsPerIncident <= 0 {
		t.Fatalf("maxLinkedAlertsPerIncident = %d: 上限が無効になっている", maxLinkedAlertsPerIncident)
	}
	if maxLinkedAlertsPerIncident > 10_000 {
		t.Errorf("maxLinkedAlertsPerIncident = %d: 詳細 API が耐えられない水準まで緩んでいる（実測 85,265 件で使用不能）",
			maxLinkedAlertsPerIncident)
	}
}
