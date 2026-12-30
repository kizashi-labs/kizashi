package notification

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"

	"github.com/edr-platform/server/internal/metrics"
)

// アラートのルーティング（routing.go）の約束:
//
//	一致したルールがあれば、その送り先だけへ送る
//	一致しない・決められない・送り先が使えない・届かない → 既定の送り先へ
//	既定へ落ちたことは notification_routing の失敗として数える
//
// **ルールの誤りで通知が止まる形を作らない**ことが、この表の目的です。

type routeSender struct {
	mu    sync.Mutex
	got   []string
	fail  bool
	count int32
}

func (s *routeSender) Send(_ context.Context, n *AlertNotification) error {
	atomic.AddInt32(&s.count, 1)
	s.mu.Lock()
	s.got = append(s.got, n.AlertID)
	s.mu.Unlock()
	if s.fail {
		return errors.New("送信先が 500 を返しました")
	}
	return nil
}
func (s *routeSender) Type() string { return "fake" }
func (s *routeSender) n() int32     { return atomic.LoadInt32(&s.count) }

type fixedDecider struct {
	rule *RouteRule
	err  error
}

func (f fixedDecider) Decide(context.Context, *AlertNotification, string) (*RouteRule, error) {
	return f.rule, f.err
}

// routedDispatcher: テナント A に既定（mail・min 5）と呼び出し（pager・min 9）、
// テナント B に other。
func routedDispatcher(t *testing.T) (*Dispatcher, map[string]*routeSender) {
	t.Helper()
	d := NewDispatcher("https://dash.local")
	chs := []ChannelConfig{
		{ID: "mail", Name: "mail", Enabled: true, MinSeverity: 5, TenantID: tenantA},
		{ID: "pager", Name: "pager", Enabled: true, MinSeverity: 9, TenantID: tenantA},
		{ID: "off", Name: "off", Enabled: false, TenantID: tenantA},
		{ID: "other", Name: "other", Enabled: true, TenantID: tenantB},
	}
	d.channels = chs
	senders := map[string]*routeSender{}
	for _, ch := range chs {
		s := &routeSender{}
		senders[ch.ID] = s
		if ch.Enabled {
			d.senders[ch.ID] = s
		}
	}
	return d, senders
}

func routeFailures() float64 {
	var out dto.Metric
	if err := metrics.BackgroundFailures.WithLabelValues("notification_routing").Write(&out); err != nil {
		return -1
	}
	return out.GetCounter().GetValue()
}

func note(sev int) *AlertNotification {
	return &AlertNotification{AlertID: "al-1", Title: "t", Severity: sev, CreatedAt: time.Now(), TenantID: tenantA}
}

func TestAMatchedRuleSendsOnlyToItsChannels(t *testing.T) {
	d, s := routedDispatcher(t)
	d.Router = fixedDecider{rule: &RouteRule{ID: "r1", Name: "呼び出し", Enabled: true, ChannelIDs: []string{"PAGER"}}}
	before := routeFailures()
	// 重大度 6 は pager の下限 9 に届かないが、ルールが名指ししているので送る。
	r := d.Notify(context.Background(), note(6))
	if s["pager"].n() != 1 || s["mail"].n() != 0 {
		t.Fatalf("pager %d 件 / mail %d 件（pager だけ 1 件であるべき）", s["pager"].n(), s["mail"].n())
	}
	if r.RouteID != "r1" || r.FellBack || r.Sent != 1 {
		t.Errorf("結果 %+v", r)
	}
	if routeFailures() != before {
		t.Error("正常にルーティングできたのに失敗が数えられています")
	}
}

func TestNoMatchSendsToTheDefaults(t *testing.T) {
	d, s := routedDispatcher(t)
	d.Router = fixedDecider{}
	d.Notify(context.Background(), note(6))
	if s["mail"].n() != 1 || s["pager"].n() != 0 || s["other"].n() != 0 {
		t.Errorf("mail %d / pager %d / other %d（既定どおり mail だけ）", s["mail"].n(), s["pager"].n(), s["other"].n())
	}
}

func TestARoutingErrorFallsBackToTheDefaultsAndIsCounted(t *testing.T) {
	d, s := routedDispatcher(t)
	d.Router = fixedDecider{err: errors.New("DB に繋がりません")}
	before := routeFailures()
	d.Notify(context.Background(), note(9))
	if s["mail"].n() != 1 || s["pager"].n() != 1 {
		t.Errorf("ルーティングを決められないとき既定へ送っていません（mail %d / pager %d）", s["mail"].n(), s["pager"].n())
	}
	if routeFailures() != before+1 {
		t.Error("決められなかったことが notification_routing として数えられていません")
	}
}

func TestUnusableRouteChannelsFallBackToTheDefaults(t *testing.T) {
	for name, ids := range map[string][]string{
		"無効":       {"off"},
		"削除済み":     {"gone"},
		"他テナント":    {"other"},
		"空":        nil,
		"全部使えない混在": {"off", "other", "gone"},
	} {
		t.Run(name, func(t *testing.T) {
			d, s := routedDispatcher(t)
			d.Router = fixedDecider{rule: &RouteRule{ID: "r", Name: "壊れた", Enabled: true, ChannelIDs: ids}}
			before := routeFailures()
			r := d.Notify(context.Background(), note(6))
			if s["mail"].n() != 1 {
				t.Errorf("既定（mail）へ届いていません: %+v", r)
			}
			if s["other"].n() != 0 || s["off"].n() != 0 {
				t.Error("他テナント・無効のチャンネルへ送っています")
			}
			if !r.FellBack || routeFailures() != before+1 {
				t.Errorf("既定へ落ちたことが見えません（FellBack=%v、失敗の増分 %v）", r.FellBack, routeFailures()-before)
			}
		})
	}
}

func TestAFailedRouteDeliveryAlsoGoesToTheDefaultsOnce(t *testing.T) {
	d, s := routedDispatcher(t)
	s["pager"].fail = true
	d.Router = fixedDecider{rule: &RouteRule{ID: "r", Name: "呼び出し", Enabled: true, ChannelIDs: []string{"pager"}}}
	before := routeFailures()
	r := d.Notify(context.Background(), note(9))
	if s["pager"].n() != 1 {
		t.Errorf("届かなかった送り先へ %d 回送っています（既定へ落ちるときに同じ宛先へ再送しない）", s["pager"].n())
	}
	if s["mail"].n() != 1 {
		t.Error("ルートの送り先へ届かなかったのに既定へ送っていません")
	}
	if !r.FellBack || r.Sent != 1 || r.Failed != 1 || routeFailures() <= before {
		t.Errorf("結果 %+v（既定へ落ちたこと・失敗 1・送信 1 が見えるべき）", r)
	}
}

func TestADisabledRuleNeverMatches(t *testing.T) {
	rules := []RouteRule{
		{ID: "off", Priority: 1, Enabled: false, ChannelIDs: []string{"x"}},
		{ID: "on", Priority: 2, Enabled: true, ChannelIDs: []string{"y"}},
	}
	if m := MatchRoute(rules, RouteFacts{Severity: 5}); m == nil || m.ID != "on" {
		t.Errorf("無効なルールを飛ばしていません: %+v", m)
	}
}

func TestRulesAreEvaluatedInPriorityOrder(t *testing.T) {
	rules := []RouteRule{
		{ID: "late", Priority: 20, Enabled: true},
		{ID: "early", Priority: 10, Enabled: true},
	}
	if m := MatchRoute(rules, RouteFacts{}); m == nil || m.ID != "early" {
		t.Errorf("priority の小さいほうが先に当たるべき: %+v", m)
	}
}

func TestRouteConditions(t *testing.T) {
	f := RouteFacts{Severity: 8, RuleKey: "builtin:Mimikatz", RuleName: "Credential Dumping via Mimikatz",
		MitreTechnique: "T1003.001", AgentGroupID: "G-1", Hostname: "WIN-01"}
	cases := []struct {
		name string
		c    RouteConditions
		want bool
	}{
		{"空は全部に当たる", RouteConditions{}, true},
		{"重大度の下限", RouteConditions{MinSeverity: 8}, true},
		{"重大度の下限に届かない", RouteConditions{MinSeverity: 9}, false},
		{"重大度の上限を超える", RouteConditions{MaxSeverity: 7}, false},
		{"rule_key 完全一致", RouteConditions{RuleKeys: []string{"builtin:Mimikatz"}}, true},
		{"rule_key 前方一致", RouteConditions{RuleKeys: []string{"builtin:*"}}, true},
		{"rule_key 違い", RouteConditions{RuleKeys: []string{"rule:1", "detector:x"}}, false},
		{"rule_key は前方一致の指定が無ければ完全一致", RouteConditions{RuleKeys: []string{"builtin:"}}, false},
		{"規則名の部分一致（大小無視）", RouteConditions{RuleNames: []string{"mimikatz"}}, true},
		{"親技法で子技法を拾う", RouteConditions{MitreTechniques: []string{"t1003"}}, true},
		{"T100 は T1003 に当たらない", RouteConditions{MitreTechniques: []string{"T100"}}, false},
		{"端末グループ", RouteConditions{AgentGroupIDs: []string{"g-1"}}, true},
		{"端末名", RouteConditions{Hostnames: []string{"win-01"}}, true},
		{"AND: 1 つでも外れれば外れる", RouteConditions{MinSeverity: 8, Hostnames: []string{"LINUX-01"}}, false},
		{"OR: 候補のどれかに当たれば当たる", RouteConditions{Hostnames: []string{"LINUX-01", "WIN-01"}}, true},
	}
	for _, c := range cases {
		if got := c.c.Matches(f); got != c.want {
			t.Errorf("%s: %v（期待 %v）", c.name, got, c.want)
		}
	}
	// rule_key の無いアラートは rule_key 条件に当たらない（前方一致でも）。
	if (RouteConditions{RuleKeys: []string{"*"}}).Matches(RouteFacts{}) {
		t.Error("rule_key の無いアラートが `*` に当たっています")
	}
}

func TestParseRouteConditionsRejectsWhatWouldWidenTheRule(t *testing.T) {
	for name, raw := range map[string]string{
		"綴り違いの項目": `{"min_severty": 8}`,
		"範囲外の重大度": `{"min_severity": 11}`,
		"下限が上限超え": `{"min_severity": 9, "max_severity": 6}`,
		// 入口が重大度 5 未満を Dispatcher へ渡さないので、保存できても配送に使われない。
		"通知されない上限": `{"max_severity": 4}`,
		"通知されない下限": `{"min_severity": 1}`,
	} {
		if _, err := ParseRouteConditions([]byte(raw)); err == nil {
			t.Errorf("%s (%s) を受けています —— 黙って捨てると意図より広く当たるルールになります", name, raw)
		}
	}
	c, err := ParseRouteConditions([]byte(`{"rule_keys": [" builtin:x ", ""]}`))
	if err != nil || len(c.RuleKeys) != 1 || c.RuleKeys[0] != "builtin:x" {
		t.Errorf("空白・空の候補を落としていません: %+v %v", c, err)
	}
}

func TestTheRouterDoesNotLookUpFactsWithoutEnabledRules(t *testing.T) {
	var facts int32
	r := &Router{
		Rules: func(context.Context, string) ([]RouteRule, error) {
			return []RouteRule{{ID: "x", Enabled: false}}, nil
		},
		Facts: func(context.Context, string) (RouteFacts, bool, error) {
			atomic.AddInt32(&facts, 1)
			return RouteFacts{}, false, nil
		},
		TTL: time.Minute,
	}
	if m, err := r.Decide(context.Background(), note(5), tenantA); m != nil || err != nil {
		t.Fatalf("m=%v err=%v", m, err)
	}
	if facts != 0 {
		t.Error("有効なルールが無いのにアラートの属性を引いています（通知ごとに 1 問い合わせ増える）")
	}
}

func TestTheRouterUsesTheAlertRowAndCachesRules(t *testing.T) {
	var loads, hits int32
	now := time.Unix(1000, 0)
	r := &Router{
		Rules: func(context.Context, string) ([]RouteRule, error) {
			atomic.AddInt32(&loads, 1)
			return []RouteRule{{ID: "k", Enabled: true, Conditions: RouteConditions{RuleKeys: []string{"detector:beacon"}}}}, nil
		},
		Facts: func(context.Context, string) (RouteFacts, bool, error) {
			return RouteFacts{Severity: 7, RuleKey: "detector:beacon"}, true, nil
		},
		Hit: func(context.Context, string) error { atomic.AddInt32(&hits, 1); return nil },
		TTL: 30 * time.Second,
		now: func() time.Time { return now },
	}
	for i := 0; i < 3; i++ {
		m, err := r.Decide(context.Background(), note(7), tenantA)
		if err != nil || m == nil || m.ID != "k" {
			t.Fatalf("rule_key で当たっていません: %v %v", m, err)
		}
	}
	if loads != 1 {
		t.Errorf("TTL 内にルールを %d 回読んでいます", loads)
	}
	now = now.Add(31 * time.Second)
	_, _ = r.Decide(context.Background(), note(7), tenantA)
	if loads != 2 {
		t.Errorf("TTL を過ぎても読み直していません（%d 回）", loads)
	}
	deadline := time.Now().Add(2 * time.Second)
	for atomic.LoadInt32(&hits) < 4 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if atomic.LoadInt32(&hits) != 4 {
		t.Errorf("一致件数の記録が %d 回（4 回であるべき）", hits)
	}
}

func TestTheRouterReportsAFactsError(t *testing.T) {
	r := &Router{
		Rules: func(context.Context, string) ([]RouteRule, error) { return []RouteRule{{ID: "k", Enabled: true}}, nil },
		Facts: func(context.Context, string) (RouteFacts, bool, error) {
			return RouteFacts{}, false, errors.New("timeout")
		},
		TTL: time.Minute,
	}
	// 属性が読めないのに「条件なしのルール」に当てると、意図しない宛先へ送る。
	// 誤りとして返し、Dispatcher に既定へ送らせる。
	if m, err := r.Decide(context.Background(), note(5), tenantA); err == nil || m != nil {
		t.Errorf("属性を読めなかったのに決めています: %v %v", m, err)
	}
}
