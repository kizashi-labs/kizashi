package rules

import (
	"net/netip"
	"testing"
	"time"
)

func TestBeaconDstExcludedDefaults(t *testing.T) {
	ex := defaultBeaconExcludedDsts
	cases := []struct {
		dst  string
		want bool
		why  string
	}{
		{"127.0.0.1", true, "ループバック"},
		{"::1", true, "ループバック v6"},
		{"169.254.169.254", true, "IMDS（リンクローカル）"},
		{"169.254.169.123", true, "Amazon Time Sync（リンクローカル）"},
		{"fe80::1", true, "リンクローカル v6"},
		{"::", true, "未指定。実測でいちばん多かった宛先"},
		{"0.0.0.0", true, "未指定"},
		{"::ffff:127.0.0.1", true, "v4 射影のループバック"},

		// **ここが緩むと検知が黙って減る。** 私設アドレスは既定で外さない。
		{"172.18.0.10", false, "Docker ブリッジ。既定では外さない（設定で足す）"},
		{"10.0.0.2", false, "VPC DNS。私設だが既定では外さない"},
		{"192.168.1.10", false, "LAN 内の踏み台はビーコンの実例。外さない"},
		{"34.120.177.193", false, "外部"},
		{"", false, "解釈できない値は除外しない"},
		{"not-an-ip", false, "解釈できない値は除外しない"},
	}
	for _, tc := range cases {
		if got := beaconDstExcluded(tc.dst, ex); got != tc.want {
			t.Errorf("beaconDstExcluded(%q) = %v, want %v — %s", tc.dst, got, tc.want, tc.why)
		}
	}
}

func TestParseBeaconExcludeCIDRs(t *testing.T) {
	got := parseBeaconExcludeCIDRs(" 172.18.0.0/16 , 10.1.0.0/16 ")
	if len(got) != 2 {
		t.Fatalf("2 件のはず: %v", got)
	}
	if got[0] != netip.MustParsePrefix("172.18.0.0/16") {
		t.Errorf("前後の空白を落とせていない: %v", got[0])
	}

	// **解釈できない項目があっても、他を捨てない。**
	got = parseBeaconExcludeCIDRs("172.18.0.0/16,これはCIDRではない,10.2.0.0/16")
	if len(got) != 2 {
		t.Errorf("壊れた項目だけ捨てるはず: %v", got)
	}

	if got := parseBeaconExcludeCIDRs(""); got != nil {
		t.Errorf("空なら nil: %v", got)
	}
	// ホスト部が立っていても範囲として扱える（172.18.0.10/16 → 172.18.0.0/16）。
	got = parseBeaconExcludeCIDRs("172.18.0.10/16")
	if len(got) != 1 || !got[0].Contains(netip.MustParseAddr("172.18.5.1")) {
		t.Errorf("Masked() されていない: %v", got)
	}
}

// 除外した宛先は、周期が完璧でも発火しないこと。
//
// **判定は「発火しない」だけでは足りない。** 除外していない宛先が同じ入力で
// 発火することまで見ないと、「検知器ごと壊れた」と区別がつかない。
func TestBeaconExcludedDstNeverFires(t *testing.T) {
	base := time.Date(2026, 9, 6, 0, 0, 0, 0, time.UTC)
	feed := func(d *BeaconDetector, dst string) *BeaconMatch {
		var last *BeaconMatch
		for i := 0; i < 12; i++ {
			if m := d.observeAt("agent-1", dst, 100, base.Add(time.Duration(i)*60*time.Second)); m != nil {
				last = m
			}
		}
		return last
	}

	d := NewBeaconDetector()
	d.excludedDsts = append(defaultBeaconExcludedDsts, netip.MustParsePrefix("172.18.0.0/16"))

	if m := feed(d, "172.18.0.10"); m != nil {
		t.Errorf("除外した宛先で発火した: %+v", m)
	}
	if m := feed(d, "127.0.0.1"); m != nil {
		t.Errorf("ループバックで発火した: %+v", m)
	}

	// 対照。同じ完璧な周期で、除外していない宛先は発火する。
	if m := feed(d, "203.0.113.9"); m == nil {
		t.Error("除外していない宛先が発火しない。検知器ごと壊れている疑い")
	}

	// 除外した宛先は記録もしていないこと（窓に溜まるとメモリだけ食う）。
	if len(d.conns["agent-1|172.18.0.10"]) != 0 {
		t.Errorf("除外した宛先のタイムスタンプが溜まっている: %d 件",
			len(d.conns["agent-1|172.18.0.10"]))
	}
}
