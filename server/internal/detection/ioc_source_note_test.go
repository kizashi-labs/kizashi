package detection

import (
	"encoding/json"
	"testing"
)

// IOC アラートに配布元（出どころ）を残す。説明文と raw_event の両方。
func TestIOCAlertCarriesTheFeedSource(t *testing.T) {
	// CIDR の IOC に、その中の 1 アドレスが当たった形。IOC そのものと観測値が違う。
	hit := IOCMatch{
		IOC:       IOCRecord{Type: "ip", Value: "198.51.100.0/24", Severity: 7, Confidence: 65, FeedHosts: "feodotracker.abuse.ch,lists.blocklist.de"},
		MatchedOn: "dst_ip",
		Value:     "198.51.100.9",
	}
	if got, want := iocSourceNote(hit.IOC), "（出どころ: feodotracker.abuse.ch, lists.blocklist.de）"; got != want {
		t.Errorf("iocSourceNote = %q, want %q", got, want)
	}
	if got := iocSourceNote(IOCRecord{Type: "ip", Value: "x"}); got != "" {
		t.Errorf("配布元の無い IOC に出どころが付きました: %q", got)
	}

	event := map[string]interface{}{"dst_ip": "198.51.100.9", "process_name": "curl"}
	var raw map[string]interface{}
	if err := json.Unmarshal(iocMatchRawEvent(event, hit), &raw); err != nil {
		t.Fatalf("raw_event: %v", err)
	}
	if raw["dst_ip"] != "198.51.100.9" || raw["process_name"] != "curl" {
		t.Errorf("イベントの項目が写っていません: %v", raw)
	}
	m, ok := raw[iocMatchKey].(map[string]interface{})
	if !ok {
		t.Fatalf("%s がありません: %v", iocMatchKey, raw)
	}
	if m["value"] != "198.51.100.0/24" || m["observed"] != "198.51.100.9" || m["type"] != "ip" || m["matched_on"] != "dst_ip" {
		t.Errorf("当たった IOC が残っていません: %v", m)
	}
	hosts, _ := m["feed_hosts"].([]interface{})
	if len(hosts) != 2 || hosts[0] != "feodotracker.abuse.ch" || hosts[1] != "lists.blocklist.de" {
		t.Errorf("feed_hosts = %v", m["feed_hosts"])
	}
	// 共有しているイベントの map を書き換えない（他の検知も同じ map を読む）。
	if _, leaked := event[iocMatchKey]; leaked {
		t.Error("元のイベントに _ioc_match が書き込まれました")
	}
}
