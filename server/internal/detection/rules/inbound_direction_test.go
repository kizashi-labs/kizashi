package rules

import (
	"testing"
	"time"
)

// 受信の接続を agent がどちら向きで送るかは、出荷しているルールとの約束である。
// agent（network_collector.go）は相手 → 自分（src_ip = 相手、dst_port = 待ち受け
// ポート）で送る。ここでは同じ接続を両方の向きで流し、相手 → 自分でだけ
// 正しく判定されることを確かめる。

type inboundConn struct {
	peer       string
	peerPort   int
	listenPort int
}

// feedInbound は受信を 0.5 秒おきに流し、ルールが鳴ったかを返す。
func feedInbound(t *testing.T, rule string, peerToSelf bool, conns []inboundConn) bool {
	t.Helper()
	const self = "10.0.0.5"
	se := NewSequenceEngine()
	se.LoadRules([]*DetectionRule{shippedRule(t, rule)})
	if len(se.rules) != 1 {
		t.Fatalf("出荷しているルール %q を読み込めませんでした（%d 本）", rule, len(se.rules))
	}
	base := time.Unix(1_700_000_000, 0)
	fired := false
	for i, c := range conns {
		evt := map[string]any{
			"agent_id": "a1", "direction": "inbound", "protocol": "tcp",
			"src_ip": c.peer, "src_port": float64(c.peerPort),
			"dst_ip": self, "dst_port": float64(c.listenPort),
		}
		if !peerToSelf {
			evt["src_ip"], evt["dst_ip"] = evt["dst_ip"], evt["src_ip"]
			evt["src_port"], evt["dst_port"] = evt["dst_port"], evt["src_port"]
		}
		if len(se.observeAt("a1", "network", evt, base.Add(time.Duration(i)*500*time.Millisecond))) > 0 {
			fired = true
		}
	}
	return fired
}

func TestInboundConnectionsAreReadPeerToSelf(t *testing.T) {
	t.Skip("公開版は rulepacks/core.json を同梱しない（読むルールが無い）")
	var rdp, web, scan, clients []inboundConn
	for i := 0; i < 20; i++ {
		rdp = append(rdp, inboundConn{"203.0.113.9", 51000 + i, 3389})
		web = append(web, inboundConn{"10.0.1.20", 51000 + i, 443})
		scan = append(scan, inboundConn{"10.0.1.20", 51000 + i, 1000 + i})
	}
	for i, ip := range seqIPs("10.0.1.%d", 25) {
		clients = append(clients, inboundConn{ip, 51000 + i, 443})
	}

	for _, tc := range []struct {
		name, rule    string
		conns         []inboundConn
		want, flipped bool // flipped: 自分 → 相手のまま流したときの（間違った）結果
	}{
		{"RDP の総当たり", "RDPブルートフォース検知", rdp, true, false},
		{"ポートを舐める相手", "ポートスキャン検知", scan, true, true},
		{"同じ相手から Web への普通の接続", "ポートスキャン検知", web, false, true},
		{"多数の社内端末からの普通の接続", internalReconRuleName, clients, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := feedInbound(t, tc.rule, true, tc.conns); got != tc.want {
				t.Errorf("%s: 相手 → 自分で fired=%v, want %v", tc.rule, got, tc.want)
			}
			if got := feedInbound(t, tc.rule, false, tc.conns); got != tc.flipped {
				t.Errorf("%s: 自分 → 相手で fired=%v, want %v（向きを揃える理由が変わっています）", tc.rule, got, tc.flipped)
			}
		})
	}
}
