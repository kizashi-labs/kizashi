package detection

import (
	"context"
	"errors"
	"testing"
	"time"
)

type fixedIOCLoader []IOCRecord

func (l fixedIOCLoader) ListActiveIOCs(context.Context) ([]IOCRecord, error) { return l, nil }

// テナントの IOC は、そのテナントの端末のイベントにだけ当たる（段階 1）。共有の IOC は
// 誰にでも当たる。テナントを引けなければ共有だけ（今までどおり）。
func TestTenantIOCsMatchOnlyTheirTenantsAgents(t *testing.T) {
	m := NewIOCMatcher(fixedIOCLoader{
		{ID: "shared", Type: "ip", Value: "203.0.113.10", Severity: 7},
		{ID: "a-only", Type: "ip", Value: "203.0.113.20", Severity: 7, TenantID: "tenant-a"},
		{ID: "a-cidr", Type: "ip", Value: "198.51.100.0/24", Severity: 7, TenantID: "tenant-a"},
	})
	m.refresh(context.Background())
	m.SetTenantResolver(func(_ context.Context, agentID string) (string, error) {
		switch agentID {
		case "agent-a":
			return "tenant-a", nil
		case "agent-b":
			return "tenant-b", nil
		}
		return "", errors.New("unknown agent")
	})
	ctx := context.Background()
	ids := func(ms []IOCMatch) map[string]bool {
		out := map[string]bool{}
		for _, m := range ms {
			out[m.IOC.ID] = true
		}
		return out
	}
	ev := func(ip string) map[string]interface{} { return map[string]interface{}{"dstIp": ip} }

	if got := ids(m.CheckAgentEvent(ctx, "agent-a", ev("203.0.113.20"))); !got["a-only"] {
		t.Errorf("テナント A の端末に A の IOC が当たりません: %v", got)
	}
	if got := ids(m.CheckAgentEvent(ctx, "agent-a", ev("198.51.100.7"))); !got["a-cidr"] {
		t.Errorf("テナント A の端末に A の CIDR が当たりません: %v", got)
	}
	if got := ids(m.CheckAgentEvent(ctx, "agent-b", ev("203.0.113.20"))); len(got) != 0 {
		t.Errorf("テナント B の端末に A の IOC が当たりました: %v", got)
	}
	if got := ids(m.CheckAgentEvent(ctx, "agent-b", ev("198.51.100.7"))); len(got) != 0 {
		t.Errorf("テナント B の端末に A の CIDR が当たりました: %v", got)
	}
	for _, agent := range []string{"agent-a", "agent-b", "agent-unknown"} {
		if got := ids(m.CheckAgentEvent(ctx, agent, ev("203.0.113.10"))); !got["shared"] {
			t.Errorf("%s に共有の IOC が当たりません: %v", agent, got)
		}
	}
	// 引けない端末・CheckEvent（共有だけ）はテナントの IOC を当てない。
	if got := ids(m.CheckAgentEvent(ctx, "agent-unknown", ev("203.0.113.20"))); len(got) != 0 {
		t.Errorf("テナントを引けない端末に A の IOC が当たりました: %v", got)
	}
	if got := ids(m.CheckEvent(ev("203.0.113.20"))); len(got) != 0 {
		t.Errorf("CheckEvent（共有だけ）が A の IOC を当てました: %v", got)
	}
	if n := m.CacheSize(); n != 3 {
		t.Errorf("CacheSize = %d, want 3（テナントの IOC も数える）", n)
	}
}

// テナントの IOC が 1 件も無いうちは、端末のテナントを引かない（イベントごとの DB 往復を
// 増やさない）。
func TestNoTenantLookupWithoutTenantIOCs(t *testing.T) {
	m := NewIOCMatcher(fixedIOCLoader{{ID: "shared", Type: "ip", Value: "203.0.113.10"}})
	m.refresh(context.Background())
	called := 0
	m.SetTenantResolver(func(context.Context, string) (string, error) { called++; return "t", nil })
	m.CheckAgentEvent(context.Background(), "agent-a", map[string]interface{}{"dstIp": "203.0.113.10"})
	if called != 0 {
		t.Errorf("テナントの IOC が無いのに端末のテナントを %d 回引きました", called)
	}
}

func TestCachedTenantResolverReusesWithinTTL(t *testing.T) {
	calls := 0
	r := NewCachedTenantResolver(func(context.Context, string) (string, error) { calls++; return "t", nil }, time.Hour)
	for range 3 {
		if got, err := r(context.Background(), "agent"); err != nil || got != "t" {
			t.Fatalf("got %q, %v", got, err)
		}
	}
	if calls != 1 {
		t.Errorf("控えがあるのに %d 回引きました", calls)
	}
	failing := NewCachedTenantResolver(func(context.Context, string) (string, error) { calls++; return "", errors.New("x") }, time.Hour)
	calls = 0
	_, _ = failing(context.Background(), "a")
	_, _ = failing(context.Background(), "a")
	if calls != 2 {
		t.Errorf("引けなかった結果を控えています（呼び出し %d 回）", calls)
	}
}
