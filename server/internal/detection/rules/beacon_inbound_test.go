package rules

import (
	"context"
	"encoding/json"
	"testing"
)

// TestEngineSkipsBeaconForInbound は、受信（direction=inbound）の通信を
// ビーコン検知器に渡さないことを、**呼び出し側のガードごと**守る。
//
// 実測 (2026-11-04, 検証EC2): WIN-ENDPOINT-01 で「10.0.12.193（自分の IP）への
// ビーコン」が鳴った。dst_ip が自分になっていたのは、VPC リゾルバ・NTP・DHCP からの
// UDP の**応答**。下の reply はその 1 件をそのまま写したもの（送信元ポートが 53 なので、
// 宛先ポートで見る DNS の除外をすり抜ける）。
//
// 判定は「検知器に渡されたか」で見る（理由は TestEngineSkipsBeaconForDNSResolver）。
func TestEngineSkipsBeaconForInbound(t *testing.T) {
	const reply = `{"pid": 1664, "state": "ESTABLISHED", "dst_ip": "10.0.12.193", "src_ip": "10.0.0.2", "dst_port": 65107, "protocol": "udp", "src_port": 53, "username": "NT AUTHORITY\\NETWORK SERVICE", "direction": "inbound", "bytes_recv": 0, "bytes_sent": 0, "image_path": "C:\\Windows\\System32\\svchost.exe", "process_name": "svchost.exe"}`

	feed := func(t *testing.T, direction string) int {
		t.Helper()
		e := NewRuleEngine()
		for i := 0; i < 3; i++ {
			var evt map[string]interface{}
			if err := json.Unmarshal([]byte(reply), &evt); err != nil {
				t.Fatal(err)
			}
			evt["type"] = "network"
			evt["agent_id"] = "agent-inbound"
			if direction == "" {
				delete(evt, "direction")
			} else {
				evt["direction"] = direction
			}
			if _, err := e.Evaluate(context.Background(), evt); err != nil {
				t.Fatalf("Evaluate: %v", err)
			}
		}
		e.beacon.mu.Lock()
		defer e.beacon.mu.Unlock()
		return len(e.beacon.conns["agent-inbound|10.0.12.193"])
	}

	if n := feed(t, "inbound"); n != 0 {
		t.Errorf("受信の通信が検知器に %d 件渡っている。自分の IP がビーコンの宛先になる", n)
	}
	if n := feed(t, "Inbound"); n != 0 {
		t.Errorf("大文字の Inbound が検知器に %d 件渡っている", n)
	}

	// **対照。** 向きだけ変えたら渡ること。これが無いと「検知器ごと動いていない」と
	// 区別がつかない。
	if n := feed(t, "outbound"); n != 3 {
		t.Errorf("送信の通信が検知器に渡っていない (%d 件)。ネットワークイベントが経路に乗っていない疑い", n)
	}
	// 向きを載せない（古い・別の）エージェントのイベントは、これまでどおり数える。
	if n := feed(t, ""); n != 3 {
		t.Errorf("向きの無いイベントが検知器に渡っていない (%d 件)。判定できないものを除外している", n)
	}
}
