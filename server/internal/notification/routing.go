package notification

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/safego"
	"github.com/edr-platform/server/internal/store"
)

// アラートのルーティング（migration 152 の alert_routing_rules）。
//
// **送り出しの経路は増やしません。** ここが決めるのは「このアラートを
// どのチャンネルへ送るか」だけで、送るのは今までどおり Dispatcher.Notify の
// 同じループです（遮断器・送信履歴・失敗の計器が、ルーティングされた分にも
// そのまま効く）。
//
// 安全側の挙動（routing_test.go が固定している）:
//
//	一致するルールが無い                 → 既定（テナントの有効なチャンネル全部）
//	ルールの読み出し・属性の読み出しに失敗 → 既定へ送り、notification_routing の失敗を数える
//	一致したが送り先が 1 つも使えない      → 既定へ送り、notification_routing の失敗を数える
//	一致した送り先へ 1 件も届かなかった    → 既定へも送り、notification_routing の失敗を数える
//
// **ルールの誤りで通知が全部止まる形を作らない**ためです。ルーティングは
// 「どこへ」を絞るものであって、「送らない」を作るものではありません
// （送らない設定は抑制ルールの仕事です）。

// RouteConditions is the JSON in alert_routing_rules.conditions.
//
// 項目どうしは AND、1 つの項目の中の候補は OR。空の項目は「問わない」。
// MinRoutableSeverity は、警報が通知の入口（detection の notifyAlertCreated と
// Engine の `Severity >= 5`）を通る最低の重大度。これより低い警報は Dispatcher に
// 届かないので、ルーティングでも送り先を選べません。detection 側の
// notifyAlertThreshold と同じ値であることを試験が見ています。
const MinRoutableSeverity = 5

type RouteConditions struct {
	// MinSeverity / MaxSeverity は MinRoutableSeverity〜10（alerts.severity と同じ尺度）。0 は問わない。
	MinSeverity int `json:"min_severity,omitempty"`
	MaxSeverity int `json:"max_severity,omitempty"`
	// RuleKeys は alerts.rule_key（P4-28 の出どころ識別子。rule:<id> /
	// builtin:<題名> / detector:<名前> / custom:<id>）。末尾が `*` なら前方一致。
	RuleKeys []string `json:"rule_keys,omitempty"`
	// RuleNames は規則名の部分一致（大文字小文字を区別しない）。
	RuleNames []string `json:"rule_names,omitempty"`
	// MitreTechniques は T1059 が T1059.001 にも当たる（親技法で子技法を拾う）。
	MitreTechniques []string `json:"mitre_techniques,omitempty"`
	// AgentGroupIDs は agents.group_id（端末グループ）。
	AgentGroupIDs []string `json:"agent_group_ids,omitempty"`
	// Hostnames は端末名の完全一致（大文字小文字を区別しない）。
	Hostnames []string `json:"hostnames,omitempty"`
}

// ParseRouteConditions reads and validates a conditions document.
func ParseRouteConditions(raw []byte) (RouteConditions, error) {
	var c RouteConditions
	if len(raw) == 0 {
		return c, nil
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	// 綴りを間違えた項目を黙って捨てると「問わない」になり、
	// 意図より広く一致するルールが保存されます。
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("conditions を読めません: %w", err)
	}
	for _, s := range []int{c.MinSeverity, c.MaxSeverity} {
		if s < 0 || s > 10 {
			return c, fmt.Errorf("重大度は 1〜10 で指定してください（%d）", s)
		}
		// 入口（detection の notifyAlertCreated と Engine）が重大度 5 未満を
		// Dispatcher へ渡さないので、1〜4 を書いたルールは保存できても
		// **一度も配送に使われません**。黙って受けずに断ります。
		if s > 0 && s < MinRoutableSeverity {
			return c, fmt.Errorf("重大度 %d は指定できません。通知は重大度 %d 以上の警報でしか起きません", s, MinRoutableSeverity)
		}
	}
	if c.MinSeverity > 0 && c.MaxSeverity > 0 && c.MinSeverity > c.MaxSeverity {
		return c, fmt.Errorf("min_severity (%d) が max_severity (%d) を超えています", c.MinSeverity, c.MaxSeverity)
	}
	c.RuleKeys = cleanList(c.RuleKeys)
	c.RuleNames = cleanList(c.RuleNames)
	c.MitreTechniques = cleanList(c.MitreTechniques)
	c.AgentGroupIDs = cleanList(c.AgentGroupIDs)
	c.Hostnames = cleanList(c.Hostnames)
	return c, nil
}

func cleanList(in []string) []string {
	var out []string
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// RouteFacts is what the conditions are evaluated against.
type RouteFacts struct {
	Severity       int    `json:"severity"`
	RuleKey        string `json:"rule_key"`
	RuleName       string `json:"rule_name"`
	MitreTechnique string `json:"mitre_technique"`
	AgentGroupID   string `json:"agent_group_id"`
	Hostname       string `json:"hostname"`
}

// Matches reports whether every given condition holds for f.
func (c RouteConditions) Matches(f RouteFacts) bool {
	if c.MinSeverity > 0 && f.Severity < c.MinSeverity {
		return false
	}
	if c.MaxSeverity > 0 && f.Severity > c.MaxSeverity {
		return false
	}
	if len(c.RuleKeys) > 0 && !anyOf(c.RuleKeys, func(k string) bool {
		if p, ok := strings.CutSuffix(k, "*"); ok {
			return f.RuleKey != "" && strings.HasPrefix(f.RuleKey, p)
		}
		return f.RuleKey == k
	}) {
		return false
	}
	if len(c.RuleNames) > 0 && !anyOf(c.RuleNames, func(n string) bool {
		return f.RuleName != "" && strings.Contains(strings.ToLower(f.RuleName), strings.ToLower(n))
	}) {
		return false
	}
	if len(c.MitreTechniques) > 0 && !anyOf(c.MitreTechniques, func(t string) bool {
		got := strings.ToUpper(f.MitreTechnique)
		t = strings.ToUpper(t)
		return got != "" && (got == t || strings.HasPrefix(got, t+"."))
	}) {
		return false
	}
	if len(c.AgentGroupIDs) > 0 && !anyOf(c.AgentGroupIDs, func(g string) bool {
		return f.AgentGroupID != "" && strings.EqualFold(f.AgentGroupID, g)
	}) {
		return false
	}
	if len(c.Hostnames) > 0 && !anyOf(c.Hostnames, func(h string) bool {
		return f.Hostname != "" && strings.EqualFold(f.Hostname, h)
	}) {
		return false
	}
	return true
}

func anyOf(xs []string, pred func(string) bool) bool {
	for _, x := range xs {
		if pred(x) {
			return true
		}
	}
	return false
}

// RouteRule is one routing rule as the dispatcher sees it.
type RouteRule struct {
	ID         string
	Name       string
	Priority   int
	Enabled    bool
	Conditions RouteConditions
	ChannelIDs []string
}

// MatchRoute returns the first enabled rule (lowest priority number first)
// whose conditions hold, or nil.
func MatchRoute(rules []RouteRule, f RouteFacts) *RouteRule {
	sorted := make([]RouteRule, len(rules))
	copy(sorted, rules)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Priority < sorted[j].Priority })
	for i := range sorted {
		if sorted[i].Enabled && sorted[i].Conditions.Matches(f) {
			r := sorted[i]
			return &r
		}
	}
	return nil
}

// RouteRuleFromStore converts a stored rule. A rule whose conditions cannot
// be read is returned with an error — the caller must not treat it as
// "matches everything".
func RouteRuleFromStore(r store.AlertRoutingRule) (RouteRule, error) {
	c, err := ParseRouteConditions(r.Conditions)
	if err != nil {
		return RouteRule{}, fmt.Errorf("ルーティングルール %q: %w", r.Name, err)
	}
	return RouteRule{ID: r.ID, Name: r.Name, Priority: r.Priority, Enabled: r.Enabled,
		Conditions: c, ChannelIDs: r.ChannelIDs}, nil
}

// FactsFromStore converts the alert row's facts.
func FactsFromStore(f store.AlertRouteFacts) RouteFacts {
	return RouteFacts{Severity: f.Severity, RuleKey: f.RuleKey, RuleName: f.RuleName,
		MitreTechnique: f.MitreTechnique, AgentGroupID: f.AgentGroupID, Hostname: f.Hostname}
}

// RouteDecider picks the rule for one notification. A nil rule with a nil
// error means "no rule matched" (send to the defaults).
type RouteDecider interface {
	Decide(ctx context.Context, n *AlertNotification, tenant string) (*RouteRule, error)
}

// Router is the RouteDecider backed by the database.
//
// ルールはテナントごとに TTL（既定 30 秒）だけ手元に持ちます。api と detection は
// 別プロセスで、画面の変更を知らせる合図を足すと配線が 2 か所増えるうえ、
// 合図を落としたときに古いルールで送り続けます。TTL なら最悪でも 30 秒で揃います。
type Router struct {
	Rules func(ctx context.Context, tenant string) ([]RouteRule, error)
	// Facts reads the alert's facts. found=false: not an alert row.
	Facts func(ctx context.Context, alertID string) (RouteFacts, bool, error)
	// Hit counts a match (match_count / last_matched_at). Optional.
	Hit func(ctx context.Context, ruleID string) error
	TTL time.Duration

	now   func() time.Time
	mu    sync.Mutex
	cache map[string]routeCache
}

type routeCache struct {
	rules []RouteRule
	at    time.Time
}

// NewStoreRouter builds the Router over AlertRoutingStore.
func NewStoreRouter(s *store.AlertRoutingStore) *Router {
	return &Router{
		Rules: func(ctx context.Context, tenant string) ([]RouteRule, error) {
			rows, err := s.ListForRouting(ctx, tenant)
			if err != nil {
				return nil, err
			}
			out := make([]RouteRule, 0, len(rows))
			for _, r := range rows {
				rr, err := RouteRuleFromStore(r)
				if err != nil {
					// 1 本の壊れたルールで全体を既定へ落とすのではなく、その 1 本だけ
					// 外して数える（他のルールは効き続ける）。
					metrics.BackgroundFailed("notification_routing", err,
						"読めないルーティングルールを外して評価します", "rule_id", r.ID)
					continue
				}
				out = append(out, rr)
			}
			return out, nil
		},
		Facts: func(ctx context.Context, alertID string) (RouteFacts, bool, error) {
			f, ok, err := s.RouteFacts(ctx, alertID)
			return FactsFromStore(f), ok, err
		},
		Hit: s.RecordMatch,
		TTL: 30 * time.Second,
	}
}

func (r *Router) rulesFor(ctx context.Context, tenant string) ([]RouteRule, error) {
	now := time.Now
	if r.now != nil {
		now = r.now
	}
	r.mu.Lock()
	c, ok := r.cache[tenant]
	r.mu.Unlock()
	if ok && now().Sub(c.at) < r.TTL {
		return c.rules, nil
	}
	rules, err := r.Rules(ctx, tenant)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	if r.cache == nil {
		r.cache = map[string]routeCache{}
	}
	r.cache[tenant] = routeCache{rules: rules, at: now()}
	r.mu.Unlock()
	return rules, nil
}

// Decide implements RouteDecider.
func (r *Router) Decide(ctx context.Context, n *AlertNotification, tenant string) (*RouteRule, error) {
	rules, err := r.rulesFor(ctx, tenant)
	if err != nil {
		return nil, fmt.Errorf("ルーティングルールを読めません: %w", err)
	}
	anyEnabled := false
	for _, rr := range rules {
		anyEnabled = anyEnabled || rr.Enabled
	}
	if !anyEnabled {
		// ルールの無いテナントでは、アラートの属性を引きに行かない（1 通知 1 問い合わせを足さない）。
		return nil, nil
	}
	facts := RouteFacts{Severity: n.Severity, RuleName: n.RuleName, Hostname: n.Hostname}
	if r.Facts != nil {
		f, found, err := r.Facts(ctx, n.AlertID)
		if err != nil {
			return nil, fmt.Errorf("アラート %s の属性を読めません: %w", n.AlertID, err)
		}
		if found {
			facts = f
			// 通知側の値が詳しければそちらを使う（DB の行に規則名が無い経路がある）。
			if facts.RuleName == "" {
				facts.RuleName = n.RuleName
			}
			if facts.Hostname == "" {
				facts.Hostname = n.Hostname
			}
		}
	}
	m := MatchRoute(rules, facts)
	if m != nil && r.Hit != nil {
		id := m.ID
		safego.Go("notification.Router.hit", func() {
			hctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if err := r.Hit(hctx, id); err != nil {
				metrics.BackgroundFailed("notification_routing", err, "ルーティングの一致件数を記録できませんでした", "rule_id", id)
			}
		})
	}
	return m, nil
}
