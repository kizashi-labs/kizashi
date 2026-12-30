package store

import (
	"net/url"
	"strings"
)

// FeedMatchScope は、その一覧の IP をどの向きの通信で照合するかを返す（migration 543）。
//
// Blocklist.de と CINS Army は「こちらを攻撃してきた送信元」の一覧で、こちらから
// つなぎに行く先の判定には使えない。クラウドの IP は使い回されるので、攻撃元として
// 載った IP が、別の日には正規のサービスの裏にいる。
//
// 実測 (2026-11-04, 検証EC2): 30 日の IOC アラート 114 件は、すべて Blocklist.de の
// 4.247.188.233（Microsoft Azure の帯域）に、Windows 2 台の Windows Update
// （taskhostw.exe・MoUsoCoreWorker.exe）が 443 番で外向きにつないだもの（sev7）。
//
// 取り込みの経路は 2 つある（api の threat_feeds_handler と scheduler の FeedScheduler）。
// どちらもこの関数で決めること —— 片方だけだと、もう片方が取り込んだ分は狭まらない。
//
// ここに無い一覧は "any"（送信元・宛先のどちらでも照合）。C2 の一覧（Feodo など）は
// 宛先で当たってこそ意味があるので、狭めない。
func FeedMatchScope(feedURL string) string {
	u, err := url.Parse(feedURL)
	if err == nil {
		host := strings.ToLower(u.Hostname())
		for _, h := range attackerSourceFeedHosts {
			if host == h || strings.HasSuffix(host, "."+h) {
				return "source"
			}
		}
	}
	return "any"
}

// attackerSourceFeedHosts は「攻撃してきた送信元」だけを載せる一覧の配布元。
var attackerSourceFeedHosts = []string{
	"blocklist.de",  // lists.blocklist.de（総合・SSH など）
	"cinsscore.com", // CINS Army（攻撃・走査の送信元）
}

// FeedHost は、その IOC をどの配布元から取ったかを記録するときの名前を返す
// （migration 556 の ioc_entries.feed_hosts）。フィードの URL のホスト名を小文字で。
// 読めない URL は "" を返し、呼び出し側は何も記録しない（推測で埋めない）。
//
// フィード名や取り込み形式（"urlhaus_csv"・"custom"）ではなくホストにしたのは、
// 配布元ごとの利用条件（abuse.ch など）で行を選り分けるときに、利用者が書き換えられる
// 名前や、複数の配布元をまとめる形式名では分けられないから。
//
// 実測 (2026-11-19, 検証EC2): ioc_entries 約 139 万行のうち source_feed が空の行が
// 128 万。sources[] は形式名で、テキストの一覧（Blocklist.de・CINS・IPsum）は
// どれも "custom" になっていた。abuse.ch 由来は説明文から数えると約 65 万行あった。
func FeedHost(feedURL string) string {
	// 読めない URL を空にするのは失敗の握りつぶしではなく「記録しない」という答え。
	// 空なら書き手は feed_hosts に何も足さない（FeedMatchScope と同じ形）。
	host := ""
	if u, err := url.Parse(strings.TrimSpace(feedURL)); err == nil {
		host = strings.ToLower(u.Hostname())
	}
	return host
}
