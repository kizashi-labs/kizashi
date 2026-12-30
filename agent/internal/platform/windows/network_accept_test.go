//go:build windows

package windows

import (
	"testing"

	"github.com/edr-platform/agent/internal/collector"
	etw "github.com/edr-platform/agent/internal/platform/windows/etw"
)

// 受けた接続は相手 → 自分（dst_port = 待ち受けポート）で 1 件送る。
//
// ETW の accept は saddr / sport が自分の側なので、そのまま流すと
// rulepacks の「RDPブルートフォース検知」（dst_port=3389、group_by src_ip）に
// 永久に当たらない。
func TestInboundTCPIsReportedPeerToSelf(t *testing.T) {
	for _, tc := range []struct {
		name     string
		id       uint16
		me, peer string
	}{
		{"v4", 15, "10.0.0.5", "203.0.113.9"},
		{"v6", 31, "2001:db8::5", "2001:db8::9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := runTCPETW(NewWindowsNetworkCollector(), make(chan collector.NetworkEvent, 4),
				tcpETW(tc.id, 0, tc.me, tc.peer, 3389, 51000, 0))
			if len(got) != 1 {
				t.Fatalf("イベント %d 件、want 1: %+v", len(got), got)
			}
			e := got[0]
			if e.SrcIP != tc.peer || e.SrcPort != 51000 || e.DstIP != tc.me || e.DstPort != 3389 ||
				e.Direction != "inbound" || e.Protocol != "tcp" || e.PID != 4321 {
				t.Errorf("受信 = %+v, want %s:51000 → %s:3389 inbound", e, tc.peer, tc.me)
			}
		})
	}
}

// 向きを入れ替えるのは TCP の accept だけ。UDP の受信は saddr が最初から相手の側。
func TestOnlyTCPAcceptIsReversed(t *testing.T) {
	const me, peer = "10.0.0.5", "203.0.113.9"
	got := runTCPETW(NewWindowsNetworkCollector(), make(chan collector.NetworkEvent, 4),
		tcpETW(12, 0, me, peer, 51001, 3389, 0),
		tcpETW(43, 0, peer, me, 53, 51002, 0))
	if len(got) != 2 {
		t.Fatalf("イベント %d 件、want 2: %+v", len(got), got)
	}
	if e := got[0]; e.SrcIP != me || e.DstIP != peer || e.DstPort != 3389 || e.Direction != "outbound" {
		t.Errorf("外向きの TCP の向きが変わりました: %+v", e)
	}
	if e := got[1]; e.SrcIP != peer || e.SrcPort != 53 || e.DstIP != me || e.Direction != "inbound" {
		t.Errorf("UDP の受信の向きが変わりました: %+v", e)
	}
}

// 17 は「接続の失敗」。端点を持たないので何も出さない。
func TestTCPConnectFailureIsNotAnAccept(t *testing.T) {
	e := &etw.Event{EventData: map[string]string{"Proto": "6", "FailureCode": "3221225653"}}
	e.System.EventID = 17
	if got := runTCPETW(NewWindowsNetworkCollector(), make(chan collector.NetworkEvent, 1), e); len(got) != 0 {
		t.Errorf("接続の失敗を接続として送りました: %+v", got)
	}
}
