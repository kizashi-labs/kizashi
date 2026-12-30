package detection

import (
	"context"
	"testing"
	"time"
)

// 抑制条件 dns_query_suffix の検査。
//
// ── なぜラベル境界なのか（この検査が留めている性質） ──
//
// 自己ノイズ（エージェント自身のサーバ宛ての DNS 問い合わせ）は、PID を
// 持たない経路で残る。端末側では落とせない（agent/cmd/agent/selfdns.go は
// PID で自分の問い合わせを見分けるので、PID 0 の写しには当たらない）。
// 名前だけが手掛かりなので、サーバ側で**アラートだけ**を止める。
//
// そのとき部分一致にすると、**条件文字列を自分のドメインに含めた攻撃者が
// 抑制を乗っ取れる**。`nip.io` という条件が `evil-nip.io.attacker.test`
// にも当たる。抑制は検知を意図的に止める仕掛けなので、ここを間違えると
// 「消えたアラートは戻らない」側に外れる。
func TestSuppressionDNSQueryMatchesOnLabelBoundary(t *testing.T) {
	cases := []struct {
		name   string
		query  string
		suffix string
		want   bool
	}{
		{"完全一致", "nip.io", "nip.io", true},
		{"サブドメイン", "edr.10-0-0-1.nip.io", "nip.io", true},
		{"self-dns の _grpc_config 形", "_grpc_config.edr.10-0-0-1.nip.io", "edr.10-0-0-1.nip.io", true},
		{"完全修飾形の末尾ドット", "edr.10-0-0-1.nip.io.", "edr.10-0-0-1.nip.io", true},
		{"大文字小文字", "EDR.10-0-0-1.NIP.IO", "edr.10-0-0-1.nip.io", true},

		// ★ここが本題。部分一致ならどれも当たってしまう。
		{"ラベル境界を越える別ドメイン", "evil-nip.io", "nip.io", false},
		{"条件を含むが境界が違う", "evil-nip.io.attacker.test", "nip.io", false},
		{"条件が途中に現れるだけ", "nip.io.attacker.test", "nip.io", false},
		{"逆向き（条件のほうが長い）", "nip.io", "edr.nip.io", false},

		{"DNS 以外の事象（問い合わせ名が無い）", "", "nip.io", false},
		{"条件が空（呼ばれない形だが念のため）", "a.nip.io", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := dnsNameHasSuffix(c.query, c.suffix); got != c.want {
				t.Errorf("dnsNameHasSuffix(%q, %q) = %v, want %v", c.query, c.suffix, got, c.want)
			}
		})
	}
}

// 条件が立っている事象以外では抑制しないこと。
//
// **抑制しない方向に倒す**のがこのパッケージの方針。DNS 以外のアラートに
// `dns_query_suffix` を持つルールが当たると、運用者は DNS を絞ったつもりで
// 別の種類のアラートを消す。
func TestSuppressionDNSQueryDoesNotTouchOtherEvents(t *testing.T) {
	rule := SuppressionRule{
		ID: "r1", Name: "self-dns",
		RuleName: "DNS Query to Wildcard DNS Services",
		DNSQuery: "edr.10-0-0-1.nip.io",
	}
	m := newMatcher(t, rule)

	alert := &StoredAlert{RuleName: "DNS Query to Wildcard DNS Services - Windows", Severity: 3}

	if supp, _, _ := m.IsSuppressed(alert, SuppressionContext{DNSQuery: "edr.10-0-0-1.nip.io"}); !supp {
		t.Error("自己ノイズの問い合わせ名が抑制されていない")
	}
	if supp, _, _ := m.IsSuppressed(alert, SuppressionContext{}); supp {
		t.Error("問い合わせ名を持たない事象で抑制された——" +
			"DNS 以外のアラートまで消える")
	}
	if supp, _, _ := m.IsSuppressed(alert, SuppressionContext{DNSQuery: "evil-edr.10-0-0-1.nip.io"}); supp {
		t.Error("ラベル境界を越えて抑制された——" +
			"条件文字列を含むドメインを用意すれば抑制を乗っ取れる")
	}
}

// 綴りが 1 つでも抜けると、その経路で条件が黙って効かなくなる。
//
// `parent_image` の綴りが抜けていて `ParentProcess` がエージェント解決済みの
// 事象で一度も当たらなかったのと同じ形（SuppressionContextFrom の注記）。
func TestSuppressionContextReadsDNSQuerySpellings(t *testing.T) {
	for _, key := range dnsQuerySpellings {
		t.Run(key, func(t *testing.T) {
			got := SuppressionContextFrom(map[string]interface{}{key: "a.nip.io"})
			if got.DNSQuery != "a.nip.io" {
				t.Errorf("綴り %q を読めていない (DNSQuery=%q)", key, got.DNSQuery)
			}
		})
	}
	// ★hostname は DNS の問い合わせ名ではない。network イベントの接続先名を
	// 読むと、DNS を絞ったつもりの条件が network のアラートにも当たる。
	if got := SuppressionContextFrom(map[string]interface{}{"hostname": "a.nip.io"}); got.DNSQuery != "" {
		t.Errorf("hostname を問い合わせ名として読んでいる (DNSQuery=%q)", got.DNSQuery)
	}
}

// ラベルが 1 つだけの後方一致は、その名前空間ごと当たる。
func TestClassifySuppressionDNSQueryBreadth(t *testing.T) {
	// 1 ラベルだけなら絞り込みとみなされない。他に条件が無ければ catch-all。
	if b, why := ClassifySuppression(SuppressionRule{ID: "r", Name: "tld", DNSQuery: "com"}); b != SuppressionCatchAll {
		t.Errorf("dns_query_suffix=\"com\" が catch-all と判定されていない (%v: %s)", b, why)
	}
	// 2 ラベル以上あれば退化していない。ただし絞り込みの手掛かりとしては
	// 数えない（command_line_contains / parent_process と同じ扱い）ので wide。
	if b, _ := ClassifySuppression(SuppressionRule{ID: "r", Name: "dom", DNSQuery: "nip.io"}); b != SuppressionWide {
		t.Errorf("dns_query_suffix=\"nip.io\" 単独が wide と判定されていない (%v)", b)
	}
	// ルール名と併せれば narrow。これが運用上の形。
	r := SuppressionRule{
		ID: "r", Name: "self-dns",
		RuleName: "DNS Query to Wildcard DNS Services",
		DNSQuery: "edr.10-0-0-1.nip.io",
	}
	if b, why := ClassifySuppression(r); b != SuppressionNarrow {
		t.Errorf("想定している運用の形が narrow でない (%v: %s)", b, why)
	}
}

// countingHits は抑制ヒットの回数だけを数える SuppressionHitCounter。
type countingHits struct{ n int }

func (c *countingHits) IncrHitCount(_ context.Context, _ string) error { c.n++; return nil }

// 抑制されたアラートが 5 分の畳みの窓を使い切らないこと。
//
// ── なぜこれが要るか ──
//
// isDuplicate は「見た」ことを**記録してから** false を返す。畳みの鍵
// （sigmaDedupKey）は (エージェント, ルール) だけで、**問い合わせ名を含まない**。
//
// つまり鍵を取った 1 件目が抑制されると、その後 5 分間、同じルールの一致は
// すべて畳まれる —— **抑制条件に当たらない本物の問い合わせまで消える**。
// dns_query_suffix で自己ノイズを止めると、まさにこれが起きる形だった
// （自己ノイズは数分ごとに出るので、窓はほぼ常に埋まる）。
//
// ここでは DB に触れない: insertAlert は候補を組んで抑制を判定した時点で
// errAlertSuppressed を返すので、pool は nil のままでよい。
func TestSuppressedAlertDoesNotConsumeTheDedupWindow(t *testing.T) {
	p := NewAlertPipeline(nil, nil)
	hits := &countingHits{}
	p.SetSuppressionMatcher(newMatcher(t, SuppressionRule{
		ID: "r1", Name: "self-dns",
		RuleName: "DNS Query to Wildcard DNS Services",
		DNSQuery: "edr.10-0-0-1.nip.io",
	}), hits)

	match := SigmaMatch{
		RuleTitle: "DNS Query to Wildcard DNS Services - Windows",
		Level:     "low",
		RuleID:    "rule-1",
	}
	event := map[string]interface{}{
		"agent_id": "a1", "hostname": "ENDPOINT-02", "type": "dns",
		"query": "_grpc_config.edr.10-0-0-1.nip.io",
	}

	for i := 0; i < 3; i++ {
		p.createAlertFromSigma(context.Background(), match, event, "ev1")
	}

	if hits.n != 3 {
		t.Errorf("抑制ヒットが %d 回しか数えられていない（期待 3）——"+
			"抑制された 1 件目が畳みの窓を占めており、"+
			"**この 5 分間に来た本物の問い合わせはどのアラートにもならない**", hits.n)
	}
	if p.isDuplicate(sigmaDedupKey("a1", match), 5*time.Minute) {
		t.Error("抑制の後も畳みの鍵が残っている——抑制条件に当たらない事象まで消える")
	}
}
