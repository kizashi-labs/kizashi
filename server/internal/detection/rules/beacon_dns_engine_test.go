package rules

import (
	"context"
	"testing"
)

// TestEngineSkipsBeaconForDNSResolver は**呼び出し側のガード**を守る。
//
// `beaconDstIsDNS` 単体の検査だけでは、`rule_engine.go` の
// `if !beaconDstIsDNS(flatMap)` を外されても落ちない —— **判定関数が正しいことと、
// それが呼ばれていることは別の問い。** 最初はここに検査が無く、ガードを殺す
// 変異がビルドを通っただけで気づけなかった。
//
// ★判定は「アラートが出たか」ではなく**「検知器に渡されたか」**で見る。
// `Observe` は `time.Now()` を使うので、テストが一瞬で回すと間隔が最小値
// (10 秒) を下回り、**ガードの有無に関わらず発火しない**。それでは
// 「ガードが効いた」と「そもそも条件に届いていない」が同じ形になる。
func TestEngineSkipsBeaconForDNSResolver(t *testing.T) {
	feed := func(t *testing.T, dstPort interface{}, dst string) int {
		t.Helper()
		e := NewRuleEngine()
		for i := 0; i < 3; i++ {
			evt := map[string]interface{}{
				"type":       "network",
				"agent_id":   "agent-dns",
				"dst_ip":     dst,
				"dst_port":   dstPort,
				"protocol":   "udp",
				"bytes_sent": float64(90),
			}
			if _, err := e.Evaluate(context.Background(), evt); err != nil {
				t.Fatalf("Evaluate: %v", err)
			}
		}
		e.beacon.mu.Lock()
		defer e.beacon.mu.Unlock()
		return len(e.beacon.conns["agent-dns|"+dst])
	}

	// 53 宛ては検知器に渡さない。
	if n := feed(t, float64(53), "10.0.0.2"); n != 0 {
		t.Errorf("DNS リゾルバ宛てが検知器に %d 件渡っている。"+
			"呼び出し側のガードが外れている疑い", n)
	}

	// **対照。** ポートだけ変えたら渡ること。これが無いと
	// 「検知器ごと動いていない」と区別がつかない。
	if n := feed(t, float64(443), "203.0.113.55"); n != 3 {
		t.Errorf("53 以外が検知器に渡っていない (%d 件)。"+
			"ネットワークイベントが経路に乗っていない疑い", n)
	}
}
