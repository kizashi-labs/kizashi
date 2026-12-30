package detection

import "testing"

// 「攻撃してきた送信元」の一覧（match_scope=source）は、こちらがつなぎに行った先とは照合しない。
// 実測 (2026-11-04): Blocklist.de の Azure の IP に Windows Update が外向きにつなぎ、30 日で 114 件鳴っていた。
func TestIOCMatchScope_SourceOnlyListIgnoresDestination(t *testing.T) {
	m := newMatcherWithRecords([]IOCRecord{
		{ID: "1", Type: "ip", Value: "4.247.188.233", Severity: 7, MatchScope: "source"},
		{ID: "2", Type: "ip", Value: "198.51.100.7", Severity: 9, MatchScope: "any"},
		{ID: "3", Type: "ip", Value: "203.0.113.0/24", Severity: 7, MatchScope: "source"},
		{ID: "4", Type: "ip", Value: "192.0.2.5", Severity: 7}, // 空 = any（以前からの行）
	})
	cases := []struct {
		name  string
		event map[string]interface{}
		want  int
	}{
		{"送信元だけの一覧 × 宛先", map[string]interface{}{"dst_ip": "4.247.188.233", "src_ip": "10.0.12.193"}, 0},
		{"送信元だけの一覧 × Sysmon の宛先", map[string]interface{}{"DestinationIp": "4.247.188.233"}, 0},
		{"送信元だけの一覧 × 送信元（相手から来た通信）", map[string]interface{}{"src_ip": "4.247.188.233", "dst_ip": "10.0.12.193"}, 1},
		{"送信元だけの CIDR × 宛先", map[string]interface{}{"dst_ip": "203.0.113.9"}, 0},
		{"送信元だけの CIDR × 送信元", map[string]interface{}{"srcIp": "203.0.113.9"}, 1},
		{"両方の一覧（C2 など）× 宛先", map[string]interface{}{"dst_ip": "198.51.100.7"}, 1},
		{"MatchScope 空 × 宛先（以前と同じ）", map[string]interface{}{"dstIp": "192.0.2.5"}, 1},
	}
	for _, c := range cases {
		if got := len(m.CheckEvent(c.event)); got != c.want {
			t.Errorf("%s: 一致 %d 件、want %d", c.name, got, c.want)
		}
	}
}

// 向きで外れた一致が、重なる "any" の一致を隠さないこと（#1747 のレビュー指摘）。
func TestIOCMatchScope_RejectedMatchDoesNotHideAnEligibleOne(t *testing.T) {
	m := newMatcherWithRecords([]IOCRecord{
		// 完全一致は送信元だけ、同じ IP を含む範囲は両方。
		{ID: "1", Type: "ip", Value: "198.51.100.7", Severity: 7, MatchScope: "source"},
		{ID: "2", Type: "ip", Value: "198.51.100.0/24", Severity: 9, MatchScope: "any"},
		// 送信元だけの範囲が先、重なる "any" の範囲が後。
		{ID: "3", Type: "ip", Value: "203.0.113.0/24", Severity: 7, MatchScope: "source"},
		{ID: "4", Type: "ip", Value: "203.0.113.0/25", Severity: 9, MatchScope: "any"},
	})
	if got := m.CheckEvent(map[string]interface{}{"dst_ip": "198.51.100.7"}); len(got) != 1 || got[0].IOC.ID != "2" {
		t.Errorf("完全一致が向きで外れたとき、重なる any の範囲で当てない: %+v", got)
	}
	if got := m.CheckEvent(map[string]interface{}{"dst_ip": "203.0.113.9"}); len(got) != 1 || got[0].IOC.ID != "4" {
		t.Errorf("先に見つかった source の範囲が、後の any の範囲を隠した: %+v", got)
	}
	if got := m.CheckEvent(map[string]interface{}{"src_ip": "198.51.100.7"}); len(got) != 1 || got[0].IOC.ID != "1" {
		t.Errorf("送信元では完全一致を当てる: %+v", got)
	}
}
