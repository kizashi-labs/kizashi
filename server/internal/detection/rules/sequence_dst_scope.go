package rules

import (
	"fmt"
	"net/netip"
	"strings"
)

// ─── 宛先を内部アドレスに限る（dst_scope: internal） ───────────────────
//
// 「内部ネットワーク偵察（横展開）」は短時間に多数の**内部ホスト**へ繋ぐ動きを見る
// ルールなのに、条件は「30 秒に異なる宛先 IP 20 個」だけで、内部の限定が無かった。
// 2026-12-26 に検証サーバで実測: 60 日で 639 件。未対応の 14 件のうち中身を見た
// 分の宛先は S3・メール送信・apt・Go のモジュール配布・Windows Update の
// 外部アドレスだった。

// cgnatPrefix は RFC 6598 の共有アドレス。クラウドや VPN が内部網として使う。
var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// parseDstScope は `dst_scope:` を読む。知らない値は黙って無視しない ——
// 無視すると、絞ったつもりのルールが全部の宛先を数える。
func parseDstScope(raw string) (bool, error) {
	switch v := strings.ToLower(strings.TrimSpace(raw)); v {
	case "":
		return false, nil
	case "internal":
		return true, nil
	default:
		return false, fmt.Errorf("invalid dst_scope '%s' (internal のみ)", v)
	}
}

// internalDestination は s が内部ホストのアドレスかを返す。
// ループバック・マルチキャストは他のホストではないので含めない。
// 読めない値も含めない（内部だと確かめられないものを内部と数えない）。
func internalDestination(s string) bool {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	a = a.Unmap() // ::ffff:10.0.0.1 も 10.0.0.1 として見る
	return err == nil && (a.IsPrivate() || a.IsLinkLocalUnicast() || cgnatPrefix.Contains(a))
}

// eventDstIP はイベントから宛先 IP を取り出す（キーは flattenToStrings で小文字）。
func eventDstIP(ev timedEvent) string {
	for _, k := range []string{"dst_ip", "dstip", "destinationip"} {
		if v := ev.fields[k]; v != "" {
			return v
		}
	}
	return ""
}
