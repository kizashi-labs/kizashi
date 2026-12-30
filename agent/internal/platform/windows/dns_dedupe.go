//go:build windows

package windows

import (
	"strings"
	"sync"
	"time"

	"github.com/edr-platform/agent/internal/collector"
)

// dnsDedupe は、ETW（DNS-Client）と生ソケットの両方で拾った同じ問い合わせを
// 1 件にまとめます。
//
// ## なぜ両方を動かすか
//
// ETW の DNS-Client が見るのは **Windows の名前解決の API（DnsQuery）を通った
// 問い合わせだけ**です。自分で UDP/53 のパケットを組み立てて送るもの ——
// DNS トンネリングの道具がまさにこれ —— は生ソケットでしか拾えません。
// ETW を既定にしたとき（etwNetworkEnabled）に生ソケットを止めると、
// トンネリングや持ち出しの検知（server の dns_aggregate.go ほか）に問い合わせが
// 届かなくなる（Codex の指摘、2026-11-10）。
//
// ## まとめ方
//
// 名前解決の API を通った問い合わせは、ETW（送り主の PID 付き）と生ソケット
// （PID 無し）の両方に出ます。**ETW の方を残し**、生ソケットの方は捨てます。
//
// ETW は即時ではありません（リアルタイムのセッションでもバッファの都合で
// 1 秒前後遅れて届く）。生ソケットの方が先に届くことがあるので、生ソケットで
// 拾ったものは hold だけ手元に置き、その間に同じ（名前・種別）が ETW から
// 届いたら捨てます。届かなければ生ソケットの分を送ります。
//
// ★**「どれだけ待つか」と「どこまでを同じ問い合わせと見るか」は別の量です。**
// 前者が hold（dnsDedupeHold。ETW の配送を待つ時間）、後者が照合の窓で、
// **ETW を見た時刻が生ソケットの時刻より前にずれていてよい幅は
// dnsDedupeSkew だけ**です。
//
// 以前はどちらも hold で、窓が ±hold だった。これだと **ETW に出ない問い合わせの
// 唯一の記録を消せる** —— エージェント自身の接続先への TXT を ETW が t=0 に
// 記録した後、**別のプロセス**が同じ名前・種別の UDP/53 を自前で組み立てて
// t=3 秒に送ると、`due` は名前・種別と時刻だけでそれを重複と見なして落とす。
// しかも前者は cmd/agent/selfdns.go の自己ノイズ抑止でも送られないので、
// **サーバにはどちらも届かない**（Codex の指摘、2026-12-01、PR #2166）。
//
// ETW 写しは「問い合わせが起きた後に配送される」ので、**同じ問い合わせなら
// ETW を見た時刻は生ソケットの時刻以降**になる。前にずれるのは 2 つの配送経路の
// 順序のゆらぎの分だけなので、そこだけを skew で許す。
//
// 取り違えて落とすより、重複を送る側に倒しています。だから
//
//   - hold を過ぎてから ETW が届いた分は、両方が送られる
//   - **ETW を見た後に来た生ソケットの分は送る**（同じ問い合わせの再送なのか、
//     別プロセスの自前の問い合わせなのか、名前・種別・時刻では区別できない）
type dnsDedupe struct {
	mu      sync.Mutex
	hold    time.Duration
	etwSeen map[string]time.Time
	pending []pendingRawDNS
}

type pendingRawDNS struct {
	evt collector.DNSEvent
	at  time.Time
}

func newDNSDedupe(hold time.Duration) *dnsDedupe {
	return &dnsDedupe{hold: hold, etwSeen: map[string]time.Time{}}
}

func dnsKey(query, qtype string) string {
	return strings.ToLower(strings.TrimSuffix(query, ".")) + "|" + qtype
}

// sawETW は ETW で問い合わせを見たことを覚えます。
func (d *dnsDedupe) sawETW(evt collector.DNSEvent, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.etwSeen[dnsKey(evt.Query, evt.QueryType)] = now
}

// holdRaw は生ソケットで拾った問い合わせを、hold の間だけ手元に置きます。
func (d *dnsDedupe) holdRaw(evt collector.DNSEvent, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.pending = append(d.pending, pendingRawDNS{evt: evt, at: now})
}

// due は hold を過ぎた生ソケットの問い合わせのうち、ETW で見ていないものを
// 返します（送ってよいもの）。古い記憶も捨てます。
func (d *dnsDedupe) due(now time.Time) []collector.DNSEvent {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []collector.DNSEvent
	keep := d.pending[:0]
	for _, p := range d.pending {
		if now.Sub(p.at) < d.hold {
			keep = append(keep, p)
			continue
		}
		seen, ok := d.etwSeen[dnsKey(p.evt.Query, p.evt.QueryType)]
		// 同じ問い合わせと見るのは、ETW を見た時刻が
		//   [生ソケットの時刻 - dnsDedupeSkew, 生ソケットの時刻 + hold]
		// に入るときだけ。**前側を hold にしないこと**（型の説明を参照）——
		// ETW より後に来た生ソケットの分は、別プロセスの自前の問い合わせと
		// 区別できないので送る。
		if ok && seen.After(p.at.Add(-dnsDedupeSkew)) && !seen.After(p.at.Add(d.hold)) {
			continue
		}
		out = append(out, p.evt)
	}
	d.pending = keep
	for k, t := range d.etwSeen {
		if now.Sub(t) > 4*d.hold {
			delete(d.etwSeen, k)
		}
	}
	return out
}
