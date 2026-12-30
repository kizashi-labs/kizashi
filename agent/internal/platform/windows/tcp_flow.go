//go:build windows

package windows

import (
	"container/list"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/edr-platform/agent/internal/collector"
)

// 接続ごとの送受信量を数え、接続の終わりに合計を 1 件出すための表。
//
// Microsoft-Windows-Kernel-Network は送信・受信・切断も最初から配送していて、
// ハンドラが EventID で捨てていた（UDP と同じ。udp_flow.go）。購読は変わらない。
//
// 実測 (2026-12-28、Windows 11、自分の LAN アドレスどうし・IPv6・外向き):
//
//	送信 (10 / 26) の size の合計   アプリが write した量と一致（200,000 / 5,000,000）
//	受信 (11 / 27) の size の合計   アプリが read した量と一致（2,500 / 769 / 103）
//	TCPCOPY (18 / 34)               **受信と同じデータをもう一度数える**。足すと 2 倍になる
//	切断 (13 / 29)                  送受信の後に来る。RST で切っても来る
//	saddr / sport                   受信でも常に自分の側（向きで入れ替わらない）
//	connid                          常に 0。鍵に使えないので 5 組で引く
//
// TCP のヘッダも SYN / FIN も入っていないので、Linux（tcp_sock の累計）のような
// 差し引きは要らない。
//
// **覚えるのは、始まり（network）を実際に送った外向きの接続だけ。** 受けた側・
// ループバック・起動前からの接続・つながらなかった接続は表に無いので、終わりも出ない。

// tcpFlowMax は同時に覚えておく接続の上限。切断を取りこぼした接続は表に残り
// 続けるので、上限が無いと太り続ける。あふれたら最も長く動きの無いものから捨てる
// ので、残骸が新しい接続を締め出すことは無い。
const tcpFlowMax = 16384

type tcpFlowKey struct {
	src, dst string
	sport    uint16
	dport    uint16
}

type tcpFlow struct {
	key        tcpFlowKey
	start      time.Time
	pid        uint32
	username   string
	sent, recv uint64
}

// tcpFlowTable は上限つきの表。lru の先頭が最後に動いた接続。
type tcpFlowTable struct {
	mu    sync.Mutex
	max   int
	flows map[tcpFlowKey]*list.Element
	lru   *list.List
}

func newTCPFlowTable(limit int) *tcpFlowTable {
	return &tcpFlowTable{max: limit, flows: make(map[tcpFlowKey]*list.Element), lru: list.New()}
}

// open は始まりを送った接続を覚える。同じ 5 組が残っていれば（前の接続の切断を
// 取りこぼした）置き換える —— 前の接続の量を新しい接続に足さないため。
func (t *tcpFlowTable) open(f tcpFlow) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if old, ok := t.flows[f.key]; ok {
		t.lru.Remove(old)
	} else if t.lru.Len() >= t.max {
		oldest := t.lru.Back()
		t.lru.Remove(oldest)
		delete(t.flows, oldest.Value.(*tcpFlow).key)
		recordTCPFlowEvicted()
	}
	t.flows[f.key] = t.lru.PushFront(&f)
}

// add は送受信した量を足す。覚えていない接続は何もしない。
func (t *tcpFlowTable) add(k tcpFlowKey, sent, recv uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	el, ok := t.flows[k]
	if !ok {
		return
	}
	f := el.Value.(*tcpFlow)
	f.sent += sent
	f.recv += recv
	t.lru.MoveToFront(el)
}

// close は接続を表から外して返す。覚えていない接続は false。
func (t *tcpFlowTable) close(k tcpFlowKey) (tcpFlow, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	el, ok := t.flows[k]
	if !ok {
		return tcpFlow{}, false
	}
	t.lru.Remove(el)
	delete(t.flows, k)
	return *el.Value.(*tcpFlow), true
}

// closeEvent は終わりのイベントを組む。ID と Timestamp は呼び出し側が入れる。
//
// 長さは 2 つの ETW イベントの時刻の差。処理した時刻の差にすると、コールバックが
// 遅れたぶんだけ狂う。時計が戻って負になったら 0（＝不明）にする。
func (f tcpFlow) closeEvent(end time.Time) collector.NetworkEvent {
	return collector.NetworkEvent{
		SrcIP:     f.key.src,
		SrcPort:   f.key.sport,
		DstIP:     f.key.dst,
		DstPort:   f.key.dport,
		Protocol:  "tcp",
		Direction: "outbound",
		PID:       f.pid,
		Username:  f.username,
		Closed:    true,
		BytesSent: f.sent,
		BytesRecv: f.recv,
		Duration:  max(end.Sub(f.start), 0),
	}
}

// tcpFlowsEvicted は、上限で捨てた接続の累計（その接続の終わりは出ない）。
var tcpFlowsEvicted atomic.Uint64

func recordTCPFlowEvicted() {
	n := tcpFlowsEvicted.Add(1)
	if n == 1 || n%1000 == 0 {
		slog.Warn("通信量を数えている接続が上限に達したため、最も長く動きの無いものを捨てました（その接続の終わりは報告されません）",
			"limit", tcpFlowMax, "tcp_flows_evicted_total", n)
	}
}
