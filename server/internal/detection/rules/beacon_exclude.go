package rules

import (
	"log/slog"
	"net/netip"
	"os"
	"strings"
)

// ビーコン検知の宛先除外。
//
// 2026-09-06 に検証EC2 で実測した内訳（7日ぶん・宛先別）:
//
//	172.18.0.10    71   Docker ブリッジ上の別コンテナ
//	34.120.177.193 59   grafana の外部通信
//	172.18.0.9     24   コンテナ
//	203.0.113.10   23   ホスト自身のパブリック IP
//	172.18.0.7/.11/.12/.13  計 68   コンテナ
//
// **163/256 件（64%）が Docker ブリッジ宛て**だった。api・postgres・nats・
// detection・grafana・prometheus はブリッジ上で定期的に通信する（ヘルスチェック、
// メトリクス取得、JetStream の心拍）。周期は一定でジッタはほぼゼロ ——
// **ビーコン検知器の定義そのもの**で、原理的に必ず当たる。
//
// これは検証環境固有ではない。**Docker や Kubernetes を動かしている監視対象なら
// どこでも同じことが起きる。**
//
// ★**既定で外すのはループバック・リンクローカル・未指定アドレスだけ。**
// プライベート範囲を一律に外すと、**LAN 内の横展開 C2 を落とす** ——
// 内部の踏み台へのビーコンは実際の攻撃で最もよく見る形の一つで、
// 「ノイズが減る」ことと「検知が減る」ことを取り違えてはいけない。
// 環境ごとの範囲（`172.18.0.0/16` など）は設定で足す。

// beaconExcludeEnv — 追加の除外 CIDR をカンマ区切りで受ける環境変数。
const beaconExcludeEnv = "EDR_BEACON_EXCLUDE_CIDRS"

// defaultBeaconExcludedDsts — 宛先として意味を持たない範囲。
//
// ここに私設アドレス（10/8・172.16/12・192.168/16）は**入れない**。
var defaultBeaconExcludedDsts = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),    // ループバック
	netip.MustParsePrefix("::1/128"),        // ループバック (v6)
	netip.MustParsePrefix("169.254.0.0/16"), // リンクローカル（IMDS 169.254.169.254 を含む）
	netip.MustParsePrefix("fe80::/10"),      // リンクローカル (v6)
	netip.MustParsePrefix("0.0.0.0/32"),     // 未指定
	netip.MustParsePrefix("::/128"),         // 未指定（実測で最多だった `::` はこれ）
}

// beaconExcludedDsts は既定の除外範囲に、環境変数で指定された範囲を足して返す。
//
// **解析できない項目は捨てずに警告する。** 黙って捨てると、綴りを間違えた運用者は
// 「設定したのに効かない」を延々と追うことになる —— この repo で何度も起きている形。
func beaconExcludedDsts() []netip.Prefix {
	out := make([]netip.Prefix, 0, len(defaultBeaconExcludedDsts)+4)
	out = append(out, defaultBeaconExcludedDsts...)
	out = append(out, parseBeaconExcludeCIDRs(os.Getenv(beaconExcludeEnv))...)
	return out
}

// parseBeaconExcludeCIDRs は環境変数の値を CIDR の並びとして解釈する。
func parseBeaconExcludeCIDRs(raw string) []netip.Prefix {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []netip.Prefix
	for _, item := range strings.Split(raw, ",") {
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		// **失敗側で continue しない。** 「失敗したら飛ばす」形はループを
		// 黙らせる書き方として検査で数えられており（skipped_row_test.go の
		// 上限は 0）、上限を緩めるより肯定形で書くほうが筋がよい。
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
		} else {
			slog.Warn("ビーコン除外 CIDR を解釈できませんでした。この項目は無視します",
				"env", beaconExcludeEnv, "value", s, "error", err)
		}
	}
	return out
}

// beaconDstExcluded は宛先が除外範囲に入るかを返す。
//
// **解釈できないアドレスは除外しない。** 判定できないものを「安全側」と読んで
// 落とすと、検知が黙って減る。
func beaconDstExcluded(dstIP string, excluded []netip.Prefix) bool {
	addr, err := netip.ParseAddr(dstIP)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, p := range excluded {
		if p.Contains(addr) {
			return true
		}
		// v4 射影の v6 表記（::ffff:127.0.0.1）を v4 の範囲でも見る。
		if p.Addr().Is4() && addr.Is4In6() {
			if p.Contains(addr.Unmap()) {
				return true
			}
		}
	}
	return false
}
