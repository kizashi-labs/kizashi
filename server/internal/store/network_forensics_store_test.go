package store

import (
	"strings"
	"testing"
	"time"
)

// 絞りの検査（DB に触れない分）。

func TestNetworkForensicsFilterNormalize(t *testing.T) {
	f := NetworkForensicsFilter{}
	d, err := f.Normalize()
	if err != nil || d != 24*time.Hour || f.Range != "24h" || f.Limit != NetworkForensicsDefaultLimit {
		t.Fatalf("既定値: d=%v err=%v f=%+v", d, err, f)
	}

	ok := []NetworkForensicsFilter{
		{Range: "7d", IP: "10.0.", Port: 443, Process: " wget ", Limit: 2000},
		{IP: "fe80::1"},
		{AgentID: "6f1c2a3b-0000-4000-8000-000000000001"},
	}
	for _, f := range ok {
		if _, err := f.Normalize(); err != nil {
			t.Errorf("%+v を断った: %v", f, err)
		}
	}

	bad := map[string]NetworkForensicsFilter{
		"期間":            {Range: "30d"},
		"端末が UUID でない":  {AgentID: "host-1"},
		"ip に LIKE の記号": {IP: "10.%"},
		"ip に _":        {IP: "10_0"},
		"ip に引用符":       {IP: "1' OR '1"},
		"宛先に LIKE の記号":  {DstIP: "10.%"},
		"ポート":           {Port: 70000},
		"件数の上限":         {Limit: NetworkForensicsMaxLimit + 1},
		"負の件数":          {Limit: -1},
		"長すぎる問い合わせ名":    {Query: strings.Repeat("a", 254)},
	}
	for name, f := range bad {
		if _, err := f.Normalize(); err == nil {
			t.Errorf("%s: 断っていない (%+v)", name, f)
		}
	}
}

func TestParseNetworkForensicsPortAndLimit(t *testing.T) {
	if p, err := ParseNetworkForensicsPort(""); p != 0 || err != nil {
		t.Errorf("空のポート → %d %v", p, err)
	}
	if p, err := ParseNetworkForensicsPort("443"); p != 443 || err != nil {
		t.Errorf("443 → %d %v", p, err)
	}
	for _, s := range []string{"0", "abc", "65536", "-1"} {
		if _, err := ParseNetworkForensicsPort(s); err == nil {
			t.Errorf("ポート %q を通した", s)
		}
	}
	for _, s := range []string{"0", "x", "-5"} {
		if _, err := ParseNetworkForensicsLimit(s); err == nil {
			t.Errorf("件数 %q を通した", s)
		}
	}
}

// テナントの条件は必ず入り、絞りの値は SQL の文字列に入らず引数で渡ること。
func TestNetworkWhereKeepsTenantAndBindsValues(t *testing.T) {
	f := NetworkForensicsFilter{AgentID: "6f1c2a3b-0000-4000-8000-000000000001", IP: "10.0.", Port: 443, Process: "wget"}
	sql, args := networkWhere("network", f, time.Now(), "11111111-1111-1111-1111-111111111111")
	if !strings.Contains(sql, "a.tenant_id = $1::uuid") {
		t.Errorf("テナントの条件が無い: %s", sql)
	}
	for _, v := range []string{"10.0.", "wget", "6f1c2a3b"} {
		if strings.Contains(sql, v) {
			t.Errorf("値 %q が SQL の文字列に入っている: %s", v, sql)
		}
	}
	if len(args) != 6 {
		t.Errorf("引数 %d 個, want 6: %v", len(args), args)
	}
	// ip は送信元と宛先の両方を、同じ引数で見る
	if strings.Count(sql, "$5::text || '%'") != 2 {
		t.Errorf("ip の条件が送信元と宛先の両方に無い: %s", sql)
	}

	// 宛先の完全一致は宛先だけを見る（前方一致でも、送信元でもない）
	esql, eargs := networkWhere("network", NetworkForensicsFilter{DstIP: "10.0.0.1"}, time.Now(), "t")
	if !strings.Contains(esql, "COALESCE(e.raw_data->>'dst_ip','') = $3::text") || strings.Contains(esql, "src_ip") || strings.Contains(esql, "LIKE") || len(eargs) != 3 {
		t.Errorf("宛先の完全一致: %s %v", esql, eargs)
	}

	// dns では ip とポートを使わず、問い合わせ名で絞る
	dsql, dargs := networkWhere("dns", NetworkForensicsFilter{IP: "10.", Port: 53, Query: "evil"}, time.Now(), "t")
	if strings.Contains(dsql, "dst_ip") || strings.Contains(dsql, "dst_port") || len(dargs) != 3 {
		t.Errorf("dns の条件: %s %v", dsql, dargs)
	}
}

func TestDestinationUnknown(t *testing.T) {
	for _, c := range []struct {
		ip   string
		port int
		want bool
	}{
		{"::", 0, true}, {"", 443, true}, {"0.0.0.0", 80, true}, {"10.0.0.2", 0, true},
		{"10.0.0.2", 53, false}, {"fe80::1", 443, false},
	} {
		if got := DestinationUnknown(c.ip, c.port); got != c.want {
			t.Errorf("%s:%d → %v, want %v", c.ip, c.port, got, c.want)
		}
	}
}
