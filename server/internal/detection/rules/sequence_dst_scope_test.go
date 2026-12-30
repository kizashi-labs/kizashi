package rules

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const internalReconRuleName = "内部ネットワーク偵察（横展開）"

// 出荷しているルール本文をそのまま読む（写しで試すと、指定が消えても緑のまま残る）。
func shippedInternalReconRule(t *testing.T) *DetectionRule {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "rulepacks", "core.json"))
	if err != nil {
		t.Fatalf("rulepacks/core.json を読めません: %v", err)
	}
	var pack struct {
		Rules []struct {
			Name    string `json:"name"`
			Content string `json:"content"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(raw, &pack); err != nil {
		t.Fatalf("rulepacks/core.json を解釈できません: %v", err)
	}
	for _, r := range pack.Rules {
		if r.Name == internalReconRuleName {
			return &DetectionRule{ID: "recon", Name: r.Name, Type: "behavioral", Enabled: true, Severity: 7, Content: r.Content}
		}
	}
	t.Fatalf("rulepacks/core.json に %q がありません", internalReconRuleName)
	return nil
}

func feedReconIPs(t *testing.T, ips []string) bool {
	t.Helper()
	se := NewSequenceEngine()
	se.LoadRules([]*DetectionRule{shippedInternalReconRule(t)})
	if len(se.rules) != 1 {
		t.Fatalf("出荷しているルールを読み込めませんでした（%d 本）", len(se.rules))
	}
	base := time.Unix(1_700_000_000, 0)
	fired := false
	for i, ip := range ips {
		evt := map[string]any{"agent_id": "a1", "dst_ip": ip, "dst_port": float64(445)}
		if len(se.observeAt("a1", "network", evt, base.Add(time.Duration(i)*time.Second))) > 0 {
			fired = true
		}
	}
	return fired
}

func seqIPs(format string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf(format, i+1)
	}
	return out
}

func TestInternalRecon_ExternalDestinationsDoNotCount(t *testing.T) {
	t.Skip("公開版は rulepacks/core.json を同梱しない（読むルールが無い）")
	// 実測した形: S3・apt などの外部アドレスへ短時間に多数。
	if feedReconIPs(t, seqIPs("52.219.4.%d", 25)) {
		t.Error("外部アドレスだけで「内部ネットワーク偵察」が鳴りました")
	}
	if feedReconIPs(t, append(seqIPs("52.219.4.%d", 10), seqIPs("10.0.1.%d", 19)...)) {
		t.Error("外部の宛先を、内部 19 個に足して数えました")
	}
}

func TestInternalRecon_InternalSweepStillFires(t *testing.T) {
	t.Skip("公開版は rulepacks/core.json を同梱しない（読むルールが無い）")
	for _, f := range []string{"10.0.1.%d", "172.19.0.%d", "192.168.1.%d", "100.64.3.%d", "169.254.9.%d", "::ffff:10.0.1.%d", "fd00::%d", "fe80::%d"} {
		if !feedReconIPs(t, seqIPs(f, 20)) {
			t.Errorf("内部アドレス 20 個（%s）で鳴りませんでした", f)
		}
	}
	// 外部への通信が混ざっていても、内部が 20 個あれば鳴る。
	var mixed []string
	for i, ip := range seqIPs("10.0.1.%d", 20) {
		mixed = append(mixed, ip)
		if i%4 == 0 {
			mixed = append(mixed, fmt.Sprintf("52.219.4.%d", i+1))
		}
	}
	if !feedReconIPs(t, mixed) {
		t.Error("外部への通信が混ざると、内部の偵察を見逃しました")
	}
}

func TestInternalDestination_NotOtherHosts(t *testing.T) {
	for _, s := range []string{"", "x", "127.0.0.1", "::1", "224.0.0.251", "ff02::1", "255.255.255.255", "0.0.0.0", "172.32.0.1", "100.128.0.1", "8.8.8.8", "2001:db8::1"} {
		if internalDestination(s) {
			t.Errorf("%q を内部ホストと数えました", s)
		}
	}
}

func TestDstScope_UnknownValueIsMalformed(t *testing.T) {
	_, err := parseSequenceRule(&DetectionRule{Name: "x", Content: "window: 30s\nthreshold: 2\ndst_scope: intrenal"})
	if err == nil {
		t.Fatal("dst_scope の綴り違いが、絞りの無いルールとして読み込まれました")
	}
}
