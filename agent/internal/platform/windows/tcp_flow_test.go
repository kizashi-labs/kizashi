//go:build windows

package windows

import (
	"fmt"
	"testing"
	"time"

	"github.com/edr-platform/agent/internal/collector"
	etw "github.com/edr-platform/agent/internal/platform/windows/etw"
)

var tcpFlowT0 = time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)

// tcpETW は実機で観測した形のイベント（saddr は常に自分の側、size は 10 進）。
func tcpETW(id uint16, at time.Duration, src, dst string, sport, dport, size int) *etw.Event {
	e := &etw.Event{EventData: map[string]string{
		"PID": "4321", "size": fmt.Sprint(size),
		"saddr": src, "daddr": dst,
		"sport": fmt.Sprint(sport), "dport": fmt.Sprint(dport), "connid": "0",
	}}
	e.System.EventID = id
	e.System.TimeCreated.SystemTime = tcpFlowT0.Add(at)
	return e
}

func runTCPETW(c *WindowsNetworkCollector, out chan collector.NetworkEvent, evs ...*etw.Event) []collector.NetworkEvent {
	for _, e := range evs {
		c.handleETWEvent(e, out)
	}
	var got []collector.NetworkEvent
	for len(out) > 0 {
		got = append(got, <-out)
	}
	return got
}

func TestTCPCloseCarriesTheConnectionTotals(t *testing.T) {
	const c4, s4, c6, s6 = "10.0.0.5", "203.0.113.9", "2001:db8::5", "2001:db8::9"
	for _, tc := range []struct {
		name                                     string
		src, dst                                 string
		connect, send, recv, tcpcopy, disconnect uint16
	}{
		{"v4", c4, s4, 12, 10, 11, 18, 13},
		{"v6", c6, s6, 28, 26, 27, 34, 29},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := func(id uint16, at time.Duration, size int) *etw.Event {
				return tcpETW(id, at, tc.src, tc.dst, 50000, 443, size)
			}
			got := runTCPETW(NewWindowsNetworkCollector(), make(chan collector.NetworkEvent, 16),
				ev(tc.connect, 0, 0),
				ev(tc.send, 10*time.Millisecond, 200000),
				ev(tc.send, 20*time.Millisecond, 158),
				ev(tc.tcpcopy, 30*time.Millisecond, 733), // 受信と同じデータ。足さない
				ev(tc.recv, 30*time.Millisecond, 733),
				ev(tc.disconnect, 1500*time.Millisecond, 0),
				ev(tc.disconnect, 1600*time.Millisecond, 0), // 2 度目は出さない
			)
			if len(got) != 2 {
				t.Fatalf("イベント %d 件、want 2（始まりと終わり）: %+v", len(got), got)
			}
			start, end := got[0], got[1]
			if start.Closed || start.BytesSent != 0 || start.BytesRecv != 0 || start.Duration != 0 {
				t.Errorf("始まりに通信量が載っています（サーバで二重に足される）: %+v", start)
			}
			if !end.Closed || end.BytesSent != 200158 || end.BytesRecv != 733 || end.Duration != 1500*time.Millisecond {
				t.Errorf("終わり = %+v, want Closed sent=200158 recv=733 dur=1.5s", end)
			}
			if end.ID == "" || end.ID == start.ID || end.Timestamp.IsZero() {
				t.Errorf("終わりの ID / 時刻が不正です: %q (始まり %q) %v", end.ID, start.ID, end.Timestamp)
			}
			if end.SrcIP != tc.src || end.DstIP != tc.dst || end.SrcPort != 50000 || end.DstPort != 443 ||
				end.PID != 4321 || end.Protocol != "tcp" || end.Direction != "outbound" {
				t.Errorf("終わりの端点・持ち主が始まりと違います: %+v", end)
			}
		})
	}
}

// 始まりを出していない接続の終わりは出さない。
func TestTCPCloseOnlyForReportedOutboundConnections(t *testing.T) {
	const me, peer = "10.0.0.5", "203.0.113.9"
	for name, evs := range map[string][]*etw.Event{
		"起動前からの接続": {tcpETW(10, 0, me, peer, 1, 2, 9), tcpETW(13, 1, me, peer, 1, 2, 0)},
		"受けた側 v4":  {tcpETW(15, 0, me, peer, 1, 2, 0), tcpETW(10, 0, me, peer, 1, 2, 9), tcpETW(13, 1, me, peer, 1, 2, 0)},
		"受けた側 v6":  {tcpETW(31, 0, "2001:db8::5", "2001:db8::9", 1, 2, 0), tcpETW(29, 1, "2001:db8::5", "2001:db8::9", 1, 2, 0)},
		"ループバック":   {tcpETW(12, 0, "127.0.0.1", "127.0.0.1", 1, 2, 0), tcpETW(13, 1, "127.0.0.1", "127.0.0.1", 1, 2, 0)},
		"接続の失敗":    {tcpETW(16, 0, me, peer, 1, 2, 0), tcpETW(13, 1, me, peer, 1, 2, 0)},
	} {
		for _, got := range runTCPETW(NewWindowsNetworkCollector(), make(chan collector.NetworkEvent, 16), evs...) {
			if got.Closed {
				t.Errorf("%s: 終わりを出しました: %+v", name, got)
			}
		}
	}

	// 始まりが送信キューの満杯で捨てられた接続も、終わりを出さない。
	c, full := NewWindowsNetworkCollector(), make(chan collector.NetworkEvent)
	c.handleETWEvent(tcpETW(12, 0, me, peer, 1, 2, 0), full)
	if got := runTCPETW(c, make(chan collector.NetworkEvent, 1), tcpETW(13, 1, me, peer, 1, 2, 0)); len(got) != 0 {
		t.Errorf("始まりを捨てた接続の終わりを出しました: %+v", got)
	}
}

// 切断を取りこぼした後に同じ 5 組が使い回されても、前の接続の量を足さない。
func TestTCPFlowReusedTupleStartsFromZero(t *testing.T) {
	const me, peer = "10.0.0.5", "203.0.113.9"
	got := runTCPETW(NewWindowsNetworkCollector(), make(chan collector.NetworkEvent, 16),
		tcpETW(12, 0, me, peer, 1, 2, 0),
		tcpETW(10, 1, me, peer, 1, 2, 5000),
		tcpETW(12, time.Minute, me, peer, 1, 2, 0),
		tcpETW(10, time.Minute, me, peer, 1, 2, 7),
		tcpETW(13, time.Minute+time.Second, me, peer, 1, 2, 0),
	)
	last := got[len(got)-1]
	if len(got) != 3 || !last.Closed || last.BytesSent != 7 || last.Duration != time.Second {
		t.Errorf("got %d 件、最後 = %+v, want sent=7 dur=1s", len(got), last)
	}
}

// 切断を取りこぼした後、同じ 5 組の新しい接続の始まりが送信キューの満杯で捨て
// られたら、前の接続の持ち主と量で終わりを出さない。
func TestTCPFlowReusedTupleWithDroppedStartIsForgotten(t *testing.T) {
	const me, peer = "10.0.0.5", "203.0.113.9"
	c := NewWindowsNetworkCollector()
	runTCPETW(c, make(chan collector.NetworkEvent, 16),
		tcpETW(12, 0, me, peer, 1, 2, 0), tcpETW(10, 1, me, peer, 1, 2, 5000))
	c.handleETWEvent(tcpETW(12, time.Minute, me, peer, 1, 2, 0), make(chan collector.NetworkEvent))
	if got := runTCPETW(c, make(chan collector.NetworkEvent, 16),
		tcpETW(10, time.Minute, me, peer, 1, 2, 7),
		tcpETW(13, time.Minute+time.Second, me, peer, 1, 2, 0)); len(got) != 0 {
		t.Errorf("始まりを捨てた接続の終わりを、前の接続として出しました: %+v", got)
	}
}

// 切断を取りこぼした接続で表が埋まっても、上限を超えず、新しい接続は数えられる。
// 捨てるのは最も長く動きの無いもの（開いた順ではない）。
func TestTCPFlowTableIsBoundedAndEvictsTheIdlest(t *testing.T) {
	key := func(i int) tcpFlowKey { return tcpFlowKey{src: "a", dst: "b", sport: uint16(i), dport: 443} }
	tbl := newTCPFlowTable(3)
	before := tcpFlowsEvicted.Load()
	for i := range 3 {
		tbl.open(tcpFlow{key: key(i)})
	}
	tbl.add(key(0), 10, 0) // 最古の 0 が動いた → 最も動きが無いのは 1
	tbl.open(tcpFlow{key: key(3)})

	if len(tbl.flows) != 3 || tbl.lru.Len() != 3 {
		t.Fatalf("表 = %d / 順 = %d, want 3", len(tbl.flows), tbl.lru.Len())
	}
	if _, ok := tbl.close(key(1)); ok {
		t.Error("最も動きの無い接続が残っています")
	}
	if f, ok := tbl.close(key(0)); !ok || f.sent != 10 {
		t.Errorf("動いている接続を捨てました: %+v %v", f, ok)
	}
	if _, ok := tbl.close(key(3)); !ok {
		t.Error("新しい接続を覚えていません")
	}
	if n := tcpFlowsEvicted.Load() - before; n != 1 {
		t.Errorf("捨てた数 = %d, want 1", n)
	}
	if len(tbl.flows) != 1 || tbl.lru.Len() != 1 {
		t.Errorf("閉じた接続が残っています: %d / %d", len(tbl.flows), tbl.lru.Len())
	}
}

// 時計が戻っても負の長さを出さない（proto の duration_ms は uint64）。
func TestTCPCloseDurationIsNeverNegative(t *testing.T) {
	if d := (tcpFlow{start: tcpFlowT0}).closeEvent(tcpFlowT0.Add(-time.Second)).Duration; d != 0 {
		t.Errorf("Duration = %v, want 0", d)
	}
}

func BenchmarkHandleTCPSend(b *testing.B) {
	c, out := NewWindowsNetworkCollector(), make(chan collector.NetworkEvent, 4)
	c.handleETWEvent(tcpETW(12, 0, "10.0.0.5", "203.0.113.9", 1, 2, 0), out)
	e := tcpETW(10, 1, "10.0.0.5", "203.0.113.9", 1, 2, 1460)
	b.ReportAllocs()
	for b.Loop() {
		c.handleETWEvent(e, out)
	}
}
