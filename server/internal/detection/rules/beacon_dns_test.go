package rules

import "testing"

// DNS リゾルバ宛てをビーコン判定から外す。
//
// 2026-09-06 の実測（検証EC2）: 除外を入れたあとに残っていたビーコン誤検知の
// うち `10.0.0.2` 宛ては**全件 53/udp**、つまり VPC のリゾルバだった。
//
// 名前解決は定期的で当然だし、**リゾルバ自体は C2 の宛先ではない** ——
// C2 のドメインは問い合わせの中身に在る。DNS を使った C2 はクエリのパターンを
// 見る別の検知器（DNSトンネリング）の担当で、ここで数えるのは二重計上。
func TestBeaconDstIsDNS(t *testing.T) {
	cases := []struct {
		name string
		m    map[string]interface{}
		want bool
	}{
		{"dst_port 数値", map[string]interface{}{"dst_port": float64(53)}, true},
		{"dst_port 文字列", map[string]interface{}{"dst_port": "53"}, true},
		{"dstPort (camel)", map[string]interface{}{"dstPort": 53}, true},
		{"DestinationPort", map[string]interface{}{"DestinationPort": uint32(53)}, true},

		// **ここが緩むと検知が黙って減る。**
		{"443 は DNS ではない", map[string]interface{}{"dst_port": float64(443)}, false},
		{"80 は DNS ではない", map[string]interface{}{"dst_port": "80"}, false},
		{"5353 は DNS ではない（前方一致で拾わないこと）",
			map[string]interface{}{"dst_port": "5353"}, false},
		{"ポートが無ければ DNS と決めつけない", map[string]interface{}{}, false},
		{"型が違えば DNS と決めつけない",
			map[string]interface{}{"dst_port": []string{"53"}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := beaconDstIsDNS(tc.m); got != tc.want {
				t.Errorf("beaconDstIsDNS(%v) = %v, want %v", tc.m, got, tc.want)
			}
		})
	}
}
