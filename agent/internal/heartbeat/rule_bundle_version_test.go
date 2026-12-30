package heartbeat

import (
	"context"
	"testing"
	"time"
)

// 台帳 P4-21 の残り 1: 端末は配っている版を受け取るだけで、自分が適用した
// 版を申告していなかった。両方の経路でサーバへ届く形になっていることと、
// 持っていないときに欄ごと送らないことを確かめる。サーバ側の受け口は
// server/internal/ingestion/rule_bundle_version_test.go が見る。

const appliedRuleVersion = "4b092f95c0ffee00112233445566778899aabbccddeeff00112233445566aabb"

func TestReporterCarriesTheAppliedRuleBundleVersion(t *testing.T) {
	sender := &mockSender{}
	r := NewReporter("a", "1.0", func() string { return "" }, "", sender, time.Hour, nil, nil, nil)
	r.SetRuleBundleVersionFunc(func() string { return appliedRuleVersion })
	r.sendOnce(context.Background())
	if got := sender.lastReq.RuleBundleVersion; got != appliedRuleVersion {
		t.Fatalf("ハートビートに載った適用版 = %q、want %q", got, appliedRuleVersion)
	}
}

func TestHTTPSenderCarriesTheAppliedRuleBundleVersion(t *testing.T) {
	body := httpBody(t, &HeartbeatRequest{RuleBundleVersion: appliedRuleVersion})
	if body["rule_bundle_version"] != appliedRuleVersion {
		t.Fatalf("rule_bundle_version = %v、want %s", body["rule_bundle_version"], appliedRuleVersion)
	}
}

// ★まだ一式を持っていない端末は欄ごと送らない。空を送ると、サーバ側で
// 「届いていない」と「申告しない古い版」の区別がつかなくなる。
func TestHTTPSenderOmitsTheRuleBundleVersionWhenNoneIsApplied(t *testing.T) {
	body := httpBody(t, &HeartbeatRequest{})
	if v, ok := body["rule_bundle_version"]; ok {
		t.Fatalf("適用版が無いのに rule_bundle_version を載せています（%v）", v)
	}
}
