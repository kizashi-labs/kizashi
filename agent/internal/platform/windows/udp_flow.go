//go:build windows

package windows

import (
	"sync"
	"time"
)

// Windows の network イベントには UDP が 1 件も無かった（負債 P4-13）。Linux は
// `/proc/net/udp` を読んでいるので、同じ network イベントの UDP 被覆が **OS で
// 非対称**だった。「観測できない」のではなく「実装されていない」。
//
// ★ 実は UDP のイベントは既に届いていて、捨てられていた。
//
// `Microsoft-Windows-Kernel-Network` のキーワードは IPv4 / IPv6 の 2 つだけで、
// **TCP と UDP を分ける鍵が無い**（実機の manifest で確認）。つまり現行の購読は
// 最初から UDP も配送しており、ハンドラが EventID で捨てていただけだった。
//
//	EventID 42 / 43   UDPv4 送信 / 受信
//	EventID 58 / 59   UDPv6 送信 / 受信
//
// ただし **そのまま流すと桁が違う。**
//
//	TCP  … connect / accept を購読 → 接続 1 回につき 1 件
//	UDP  … send / recv しか無い     → データグラム 1 個につき 1 件
//
// DNS の問い合わせ 1 往復でも複数件、動画や音声なら毎秒数千件になる。TCP と同じ
// 粒度に揃えるため、**同じ端点どうしの往来を「フロー」に畳む**。初回だけイベントを
// 出し、以降は期限が切れるまで黙る。
//
// これで「DNS の問い合わせ 1 往復 = 1 イベント」となり、TCP の「接続 1 回 =
// 1 イベント」と釣り合う。
//
// **Linux と完全に同じにはできない。** Linux が出しているのは
// `/proc/net/udp` の `state == 01`（connect 済み）の行だけで、Windows の
// `GetExtendedUdpTable` は**リモート端点を一切返さない**（ローカル束縛と PID のみ）。
// ポーリングでは同じ意味のイベントを作れないので、ETW を畳む形を採る。

const (
	// udpFlowTTL はフローを「まだ続いている」とみなす時間。これより長く途切れた
	// あとの再開は、新しいフローとしてもう一度報告する。
	//
	// 短くすると同じ通信を何度も報告し、長くすると再開を見落とす。DNS の
	// 問い合わせ間隔（数秒〜数十秒）と、ビーコンの検知に使う分解能（分単位）の
	// 間を取る。
	udpFlowTTL = 60 * time.Second

	// udpFlowMax は覚えておくフローの上限。ホスト全体の UDP が通るので、
	// 上限が無いと際限なく太る。
	udpFlowMax = 8192
)

type udpFlowKey struct {
	src, dst string
	sport    uint16
	dport    uint16
}

var (
	udpFlowMu   sync.Mutex
	udpFlowSeen = make(map[udpFlowKey]time.Time, 256)
)

// shouldEmitUDPFlow は、この端点の組み合わせを今 report すべきかを返す。
//
// **true を返すのは、そのフローを初めて見たときと、期限が切れたあとだけ。**
// 間のデータグラムは黙って落とす —— 落としているのは「同じフローの続き」で
// あって、別の通信ではない。
func shouldEmitUDPFlow(src string, sport uint16, dst string, dport uint16, now time.Time) bool {
	k := udpFlowKey{src: src, dst: dst, sport: sport, dport: dport}

	udpFlowMu.Lock()
	defer udpFlowMu.Unlock()

	if last, ok := udpFlowSeen[k]; ok && now.Sub(last) < udpFlowTTL {
		// 続いているフロー。最後に見た時刻だけ延ばす（滑走窓にはしない ——
		// 延ばし続けると、鳴り止まない通信を永久に報告しなくなる）。
		return false
	}

	if len(udpFlowSeen) >= udpFlowMax {
		// 期限切れを掃く。それでも空かなければ、太らせるより報告を諦める。
		for kk, t := range udpFlowSeen {
			if now.Sub(t) >= udpFlowTTL {
				delete(udpFlowSeen, kk)
			}
		}
		if len(udpFlowSeen) >= udpFlowMax {
			return false
		}
	}

	udpFlowSeen[k] = now
	return true
}
