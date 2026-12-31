// Package correlation provides an alert correlation engine that groups
// related security alerts into incidents based on configurable rules.
package correlation

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/alertstatus"
	"github.com/edr-platform/server/internal/safego"
	"github.com/edr-platform/server/internal/store"

	"github.com/edr-platform/server/internal/metrics"
)

// Condition is a single field comparison used within a CorrelationRule.
type Condition struct {
	Field    string `json:"field"`    // agent_id, event_type, severity, etc.
	Operator string `json:"operator"` // eq, contains, gte
	Value    string `json:"value"`
}

// CorrelationRule defines the parameters for grouping alerts into an incident.
type CorrelationRule struct {
	ID          string
	Name        string
	Description string
	EventTypes  []string // alert event types to watch
	Conditions  []Condition
	TimeWindow  time.Duration
	MinEvents   int
	Severity    int
	MITRETactic string
	MITRETech   string
}

// Incident is a correlated group of related alerts.
type Incident struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Severity    int      `json:"severity"`
	Status      string   `json:"status"` // open, investigating, resolved, closed
	AlertIDs    []string `json:"alert_ids"`
	AgentIDs    []string `json:"agent_ids"`
	MITRETactic string   `json:"mitre_tactic"`
	MITRETech   string   `json:"mitre_tech"`
	RuleID      string   `json:"correlation_rule_id"`
	// TenantID は束ねたアラートの端末のテナント（段階 0）。空は「列の既定」。
	// **相関はテナントをまたいで束ねない** —— 束ねるとテナント A のアラートが
	// テナント B のインシデントにぶら下がる。
	TenantID  string    `json:"tenant_id,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// CorrelationStats holds aggregate statistics for the correlation engine.
type CorrelationStats struct {
	TotalIncidents   int `json:"total_incidents"`
	OpenIncidents    int `json:"open_incidents"`
	RulesCount       int `json:"rules_count"`
	AlertsCorrelated int `json:"alerts_correlated"`
}

// alertEvent is an internal representation of a processed alert.
type alertEvent struct {
	AlertID   string
	AgentID   string
	TenantID  string
	EventType string
	// Subtypes are the correlation sub-type tokens derived from the alert's
	// MITRE technique and base event category (see DeriveEventSubtypes). Rule
	// EventTypes are matched against this set, not the bare base category.
	Subtypes []string
	Severity int
	Data     map[string]interface{}
	At       time.Time
}

// Engine correlates incoming alerts into incidents.
type Engine struct {
	pool      *pgxpool.Pool
	rules     []*CorrelationRule
	incidents []*Incident
	// sliding window of recent events per (tenant, rule) — bufferKey
	eventBuffer map[string][]alertEvent
	mu          sync.RWMutex

	totalCorrelated int
}

// NewEngine creates a new correlation Engine.
func NewEngine(pool *pgxpool.Pool) *Engine {
	return &Engine{
		pool:        pool,
		eventBuffer: make(map[string][]alertEvent),
	}
}

// AddRule adds a correlation rule to the engine.
func (e *Engine) AddRule(rule *CorrelationRule) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i, r := range e.rules {
		if r.ID == rule.ID {
			e.rules[i] = rule
			return
		}
	}
	e.rules = append(e.rules, rule)
}

// ProcessAlert checks all rules against the incoming alert event and returns
// a new Incident if any rule's conditions and time-window threshold are met.
func (e *Engine) ProcessAlert(
	ctx context.Context,
	alertID, agentID, eventType, mitreTech string,
	severity int,
	data map[string]interface{},
) *Incident {
	// 端末のテナントで束ねる（段階 0）。アラートの行も同じ agents の行からテナントを
	// 決めるので（store.AlertTenantFromAgentSQL）、インシデントとアラートのテナントは揃う。
	// 引けなければ ""（列の既定 ＝ 今までどおり）。
	var tenant string
	if e.pool != nil {
		t, err := store.LookupAgentTenant(ctx, e.pool, agentID)
		if err != nil {
			slog.Warn("correlation: 端末のテナントを引けません。既定のテナントで束ねます",
				"agent_id", agentID, "error", err)
		}
		tenant = t
	}
	return e.processAlert(ctx, tenant, alertID, agentID, eventType, mitreTech, severity, data)
}

// bufferKey は相関の窓の鍵。テナントごとに分ける。
func bufferKey(tenant, ruleID string) string {
	return tenant + "\x00" + ruleID
}

func (e *Engine) processAlert(
	ctx context.Context,
	tenant, alertID, agentID, eventType, mitreTech string,
	severity int,
	data map[string]interface{},
) *Incident {
	event := alertEvent{
		AlertID:   alertID,
		AgentID:   agentID,
		TenantID:  tenant,
		EventType: eventType,
		Subtypes:  DeriveEventSubtypes(eventType, mitreTech, severity, data),
		Severity:  severity,
		Data:      data,
		At:        time.Now().UTC(),
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	for _, rule := range e.rules {
		if !e.eventMatchesRule(event, rule) {
			continue
		}

		// Add to sliding window buffer for this rule
		key := bufferKey(tenant, rule.ID)
		buf := e.eventBuffer[key]
		buf = append(buf, event)

		// Prune events outside the time window
		cutoff := time.Now().UTC().Add(-rule.TimeWindow)
		pruned := buf[:0]
		for _, ev := range buf {
			if ev.At.After(cutoff) {
				pruned = append(pruned, ev)
			}
		}
		buf = pruned
		e.eventBuffer[key] = buf

		if len(buf) < rule.MinEvents {
			continue
		}

		// Check whether a matching incident is already open
		if open := e.findOpenIncident(ctx, tenant, rule.ID); open != nil {
			// Append the window's alerts to the existing incident — not just this one.
			// The alerts that filled the window below MinEvents were linked nowhere,
			// and after a restart the adopted DB incident would otherwise never
			// receive them (createIncident(rule, buf) used to carry the whole buffer).
			// Both the slice and the DB append skip alerts already linked.
			//
			// 重複は集合で 1 回ずつ見る。e.mu を持ったまま走るので、窓の件数 ×
			// 事案の件数の線形探索にすると、集中時に他の規則まで待たせる（Codex の指摘）。
			incID := open.ID
			seenAlerts := toSet(open.AlertIDs)
			seenAgents := toSet(open.AgentIDs)
			for _, ev := range buf {
				if _, dup := seenAlerts[ev.AlertID]; dup {
					continue
				}
				seenAlerts[ev.AlertID] = struct{}{}
				open.AlertIDs = append(open.AlertIDs, ev.AlertID)
				if _, dup := seenAgents[ev.AgentID]; !dup {
					seenAgents[ev.AgentID] = struct{}{}
					open.AgentIDs = append(open.AgentIDs, ev.AgentID)
				}
				e.totalCorrelated++
				if e.pool != nil {
					aID, agID := ev.AlertID, ev.AgentID
					safego.Go("correlation.Engine.persistAlertAppend", func() { e.persistAlertAppend(ctx, incID, aID, agID) })
				}
			}
			open.UpdatedAt = time.Now().UTC()
			continue
		}

		// 誤検知と判定されたアラートを窓から外し、残りで閾値を測り直す。
		// 窓はメモリにあり、後から付いた判定を知らない。外さないと、人が誤検知として
		// 閉じたインシデントが、次の無関係な 1 件で同じアラートごと立て直される。
		if e.pool != nil {
			buf = e.dropFalsePositives(ctx, buf)
			e.eventBuffer[key] = buf
			if len(buf) < rule.MinEvents {
				continue
			}
		}

		// Create a new incident
		incident := e.createIncident(rule, buf)
		incident.TenantID = tenant
		e.remember(incident)
		e.totalCorrelated += len(buf)

		// Persist to DB (best-effort)
		if e.pool != nil {
			safego.Go("correlation.Engine.persistIncident", func() { e.persistIncident(ctx, incident) })
		}

		slog.Info("correlation: incident created",
			"incident_id", incident.ID,
			"rule", rule.Name,
			"alerts", len(incident.AlertIDs),
		)
		return incident
	}
	return nil
}

// GetIncidents returns stored incidents, querying DB when available.
func (e *Engine) GetIncidents(ctx context.Context, limit int) ([]*Incident, error) {
	if e.pool != nil {
		return e.fetchIncidentsFromDB(ctx, limit)
	}
	e.mu.RLock()
	defer e.mu.RUnlock()

	out := make([]*Incident, 0, len(e.incidents))
	for i := len(e.incidents) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, e.incidents[i])
	}
	return out, nil
}

// GetStats returns aggregate engine statistics.
func (e *Engine) GetStats() CorrelationStats {
	e.mu.RLock()
	defer e.mu.RUnlock()

	openCount := 0
	for _, inc := range e.incidents {
		if inc.Status == "open" || inc.Status == "investigating" {
			openCount++
		}
	}
	return CorrelationStats{
		TotalIncidents:   len(e.incidents),
		OpenIncidents:    openCount,
		RulesCount:       len(e.rules),
		AlertsCorrelated: e.totalCorrelated,
	}
}

// ListRules returns all correlation rules.
func (e *Engine) ListRules() []*CorrelationRule {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]*CorrelationRule, len(e.rules))
	copy(out, e.rules)
	return out
}

// GetIncidentByID returns a single incident by ID.
func (e *Engine) GetIncidentByID(id string) (*Incident, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, inc := range e.incidents {
		if inc.ID == id {
			return inc, true
		}
	}
	return nil, false
}

// --- internal helpers ---

func (e *Engine) eventMatchesRule(ev alertEvent, rule *CorrelationRule) bool {
	// Check event type filter. A rule matches when any of its EventTypes is the
	// alert's base category OR one of the derived correlation sub-types.
	if len(rule.EventTypes) > 0 {
		found := false
		for _, et := range rule.EventTypes {
			if strings.EqualFold(et, ev.EventType) || containsFold(ev.Subtypes, et) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}

	// Check additional conditions
	for _, cond := range rule.Conditions {
		if !evalCondition(cond, ev) {
			return false
		}
	}
	return true
}

func evalCondition(c Condition, ev alertEvent) bool {
	// event_type is evaluated against the base category AND every derived
	// sub-type, so a rule condition like `event_type contains "credential"`
	// matches an alert whose sub-type is "credential_dump".
	if c.Field == "event_type" {
		candidates := append([]string{ev.EventType}, ev.Subtypes...)
		for _, cand := range candidates {
			if matchOp(c.Operator, cand, c.Value) {
				return true
			}
		}
		return false
	}

	var fieldVal string
	switch c.Field {
	case "agent_id":
		fieldVal = ev.AgentID
	case "severity":
		fieldVal = fmt.Sprintf("%d", ev.Severity)
	default:
		// Look in data map
		if ev.Data != nil {
			if v, ok := ev.Data[c.Field]; ok {
				fieldVal = fmt.Sprintf("%v", v)
			}
		}
	}

	return matchOp(c.Operator, fieldVal, c.Value)
}

// matchOp applies a single correlation operator to a field value.
func matchOp(op, fieldVal, want string) bool {
	switch op {
	case "eq":
		return strings.EqualFold(fieldVal, want)
	case "contains":
		return strings.Contains(strings.ToLower(fieldVal), strings.ToLower(want))
	case "gte":
		var fv, cv int
		_, _ = fmt.Sscanf(fieldVal, "%d", &fv)
		_, _ = fmt.Sscanf(want, "%d", &cv)
		return fv >= cv
	}
	return false
}

// containsFold reports whether want equals any element of list (case-insensitive).
func containsFold(list []string, want string) bool {
	for _, v := range list {
		if strings.EqualFold(v, want) {
			return true
		}
	}
	return false
}

// maxLocalIncidents は、メモリに控えるインシデントの上限。DB があるときの正は DB で、
// メモリは「書きかけ」を見分けるのと、DB 無しで組んだ試験のためにだけある。
// 以前は上限が無く、プロセスが生きている間ずっと増え続けた。
const maxLocalIncidents = 500

// persistGrace は、作ったインシデントの行が DB に着くまで待つ時間。
// persistIncident は別の goroutine で書くので、作った直後の次の一致が DB を
// 引いても、まだ行が無いことがある。その間はメモリの控えを使う。
const persistGrace = 2 * time.Minute

// openIncidentLookupTimeout は、開いているインシデントを DB に聞くときの待ち時間。
// e.mu を持ったまま聞くので短くする。
const openIncidentLookupTimeout = 3 * time.Second

// remember はインシデントをメモリに控える。古いものから捨てる。
func (e *Engine) remember(inc *Incident) {
	e.incidents = append(e.incidents, inc)
	if over := len(e.incidents) - maxLocalIncidents; over > 0 {
		e.incidents = append(e.incidents[:0:0], e.incidents[over:]...)
	}
}

// localOpenIncident は、メモリにある (tenant, ruleID) の開いたインシデントのうち
// 一番新しいものを返す。
func (e *Engine) localOpenIncident(tenant, ruleID string) *Incident {
	for i := len(e.incidents) - 1; i >= 0; i-- {
		inc := e.incidents[i]
		if inc.TenantID == tenant && inc.RuleID == ruleID && (inc.Status == "open" || inc.Status == "investigating") {
			return inc
		}
	}
	return nil
}

// findOpenIncident は、一致したアラートを足すインシデントを返す。nil なら新しく作る。
//
// **DB があるときは DB に聞く。** 以前はメモリだけを見ていたので、2 つ壊れていた
// （2026-12-11、検証 EC2 で開いた corr-0xx が 919 件。corr-012 は 10 日で 71 件）:
//
//   - api を入れ替えるとメモリが空になり、DB で開いたままのインシデントを知らずに
//     同じ規則のインシデントを立て直していた（入れ替えのたびに 1 規則 1 件ずつ増える）
//   - 分析者が画面で閉じても、メモリの状態は "open" のままで、以後の一致を
//     **閉じたインシデントに黙って足し続けた**（続きの攻撃が閉じた事案の中に消える）
//
// DB に聞けなかったときは、今までどおりメモリの控えで決める（DB の一時的な失敗で
// インシデントを乱立させないため）。
func (e *Engine) findOpenIncident(ctx context.Context, tenant, ruleID string) *Incident {
	local := e.localOpenIncident(tenant, ruleID)
	if e.pool == nil {
		return local
	}
	id, err := e.openIncidentIDFromDB(ctx, tenant, ruleID)
	if err != nil {
		// 数えて警報に乗せる（edr_background_failures_total）。読めない間は
		// メモリの控えで決めるので、ここが続くと入れ替えのたびに立て直す
		// 元の壊れ方に戻る —— ログだけでは見に行った人にしか届かない。
		metrics.BackgroundFailed("correlation_open_incident_lookup", err,
			"correlation: 開いているインシデントを DB から読めません。メモリの控えで決めます",
			"rule", ruleID)
		return local
	}
	if id != "" {
		if local != nil && local.ID == id {
			return local
		}
		for i := len(e.incidents) - 1; i >= 0; i-- {
			if inc := e.incidents[i]; inc.ID == id {
				inc.Status = "open"
				return inc
			}
		}
		// 入れ替え前に作られた行。中身は DB にあるので、足す先として控えるだけでよい。
		inc := &Incident{ID: id, TenantID: tenant, RuleID: ruleID, Status: "open", UpdatedAt: time.Now().UTC()}
		e.remember(inc)
		return inc
	}
	// DB に開いた行が無い。作ったばかりで行がまだ着いていないなら、その控えに足す。
	if local != nil && time.Since(local.CreatedAt) < persistGrace {
		return local
	}
	// それ以外は、DB の側で閉じられている。メモリの控えも閉じ、新しく立てる。
	if local != nil {
		local.Status = "closed"
	}
	return nil
}

// openIncidentIDFromDB は、(tenant, ruleID) の開いているインシデントのうち一番新しい
// ものの ID を返す。無ければ ""。テナントは persistIncident と同じ式で決める。
// 「開いている」は「終わっていない」（alertstatus.IncidentClosedSQL の外）で、
// open・investigating に加えて contained も含む（封じ込め中の事案にも足す）。
func (e *Engine) openIncidentIDFromDB(ctx context.Context, tenant, ruleID string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, openIncidentLookupTimeout)
	defer cancel()
	var id string
	err := e.pool.QueryRow(ctx,
		`SELECT id::text FROM incidents
		 WHERE correlation_rule_id = $1
		   AND status NOT IN (`+alertstatus.IncidentClosedSQL+`)
		   AND tenant_id = `+store.ExplicitTenantSQL("$2::text")+`
		 ORDER BY created_at DESC
		 LIMIT 1`,
		ruleID, tenant,
	).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return id, err
}

// dropFalsePositives は、人が誤検知と判定したアラートを除いた窓を返す。
//
// 重複排除の写しは統合先の判定に従う（写し自身は統合された時点で resolved になる。
// detection.CorrelationEngine.runOnce と同じ扱い）。解決済み（resolved）は外さない ——
// 本物だった段なので、続きが来たときに鎖の一部として要る。ここへ来るのは必ず
// 新しいアラートが着いたときなので、解決済みだけから立つことは無い。
//
// 読めなかったときは窓をそのまま返す（DB の一時的な失敗で攻撃の鎖を見落とさない）。
// 行がまだ無いアラートも残す。e.mu を持ったまま聞くので待ち時間は短くする。
func (e *Engine) dropFalsePositives(ctx context.Context, buf []alertEvent) []alertEvent {
	ids := make([]string, 0, len(buf))
	for _, ev := range buf {
		if ev.AlertID != "" {
			ids = append(ids, ev.AlertID)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, openIncidentLookupTimeout)
	defer cancel()
	fps, err := e.falsePositiveIDs(ctx, ids)
	if err != nil {
		metrics.BackgroundFailed("correlation_false_positive_lookup", err,
			"correlation: アラートの判定を DB から読めません。誤検知を除かずに束ねます")
		return buf
	}
	if len(fps) == 0 {
		return buf
	}
	drop := toSet(fps)
	kept := make([]alertEvent, 0, len(buf))
	for _, ev := range buf {
		if _, fp := drop[ev.AlertID]; !fp {
			kept = append(kept, ev)
		}
	}
	return kept
}

func (e *Engine) falsePositiveIDs(ctx context.Context, ids []string) ([]string, error) {
	rows, err := e.pool.Query(ctx,
		`SELECT a.id::text
		 FROM alerts a
		 LEFT JOIN alerts root
		        ON root.id = a.merged_into
		       AND a.status NOT IN (`+alertstatus.ActiveSQL+`)
		 WHERE a.id = ANY($1::uuid[])
		   AND (a.status = `+alertstatus.FalsePositiveSQL+`
		     OR root.status = `+alertstatus.FalsePositiveSQL+`)`,
		ids)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

func (e *Engine) createIncident(rule *CorrelationRule, events []alertEvent) *Incident {
	alertIDs := make([]string, 0, len(events))
	agentSet := map[string]struct{}{}
	for _, ev := range events {
		alertIDs = appendUnique(alertIDs, ev.AlertID)
		agentSet[ev.AgentID] = struct{}{}
	}
	agentIDs := make([]string, 0, len(agentSet))
	for aid := range agentSet {
		agentIDs = append(agentIDs, aid)
	}

	now := time.Now().UTC()
	return &Incident{
		ID:          uuid.New().String(),
		Title:       fmt.Sprintf("[%s] %s", rule.MITRETactic, rule.Name),
		Description: rule.Description,
		Severity:    rule.Severity,
		Status:      "open",
		AlertIDs:    alertIDs,
		AgentIDs:    agentIDs,
		MITRETactic: rule.MITRETactic,
		MITRETech:   rule.MITRETech,
		RuleID:      rule.ID,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
}

// persistIncident writes the incident row and then links its alerts.
//
// The alert linkage is stored twice on purpose. `incidents.alert_ids` is this
// package's own representation, but every reader elsewhere in the server goes
// through the `incident_alerts` join table instead: store.IncidentStore.List
// derives alert_count from it, timeline.Builder.BuildIncidentTimeline resolves
// an incident's alerts from it, and the SOAR and SOC-metrics queries join on it.
// Writing only the array is why correlated incidents showed "0 alerts" with an
// empty timeline everywhere outside this package.
func (e *Engine) persistIncident(ctx context.Context, inc *Incident) {
	tag, err := e.pool.Exec(ctx,
		`INSERT INTO incidents
		 (id, title, description, severity, status, alert_ids, agent_ids, mitre_tactic, mitre_tech, correlation_rule_id, tenant_id, resolved_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, `+store.ExplicitTenantSQL("$11::text")+`,
		         CASE WHEN $5::text IN (`+alertstatus.IncidentClosedSQL+`) THEN NOW() END)
		 ON CONFLICT (id) DO NOTHING`,
		inc.ID, inc.Title, inc.Description, inc.Severity, inc.Status,
		inc.AlertIDs, inc.AgentIDs, inc.MITRETactic, inc.MITRETech, inc.RuleID, inc.TenantID,
	)
	if err != nil {
		slog.Warn("correlation: failed to persist incident", "incident_id", inc.ID, "error", err)
		// incident_alerts has an FK onto incidents; without the row the linkage
		// would fail too, so stop here rather than log the same failure twice.
		return
	}
	// edr_incidents_total。**ON CONFLICT DO NOTHING があるので、
	// err == nil でも行が増えたとは限らない。** 増えた分だけ数える。
	if tag.RowsAffected() > 0 {
		metrics.IncidentsCreated.WithLabelValues(metrics.SeverityLabel(inc.Severity)).Inc()
	}
	e.persistIncidentAlerts(ctx, inc.ID, inc.AlertIDs)
}

// persistIncidentAlerts records the incident↔alert linkage in `incident_alerts`.
func (e *Engine) persistIncidentAlerts(ctx context.Context, incidentID string, alertIDs []string) {
	ids := make([]string, 0, len(alertIDs))
	for _, id := range alertIDs {
		if id != "" {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return
	}
	// Both placeholders carry an explicit cast: in an INSERT ... SELECT the
	// parameter types cannot be inferred from the target columns and the
	// statement fails at prepare time (42P08).
	_, err := e.pool.Exec(ctx,
		`INSERT INTO incident_alerts (incident_id, alert_id)
		 SELECT $1::uuid, a FROM unnest($2::text[]) AS a
		 ON CONFLICT DO NOTHING`,
		incidentID, ids,
	)
	if err != nil {
		slog.Warn("correlation: failed to link alerts to incident",
			"incident_id", incidentID, "alerts", len(ids), "error", err)
	}
}

// persistAlertAppend mirrors an append onto an already-persisted incident. Until
// this existed the append path was in-memory only, so every alert added to an
// open incident after its creation was lost on restart and invisible to the API.
func (e *Engine) persistAlertAppend(ctx context.Context, incidentID, alertID, agentID string) {
	// Empty IDs are passed as NULL so one missing value cannot fail the whole
	// statement on the ::uuid cast; the CASE arms then leave the array as is.
	var alertParam, agentParam any
	if alertID != "" {
		alertParam = alertID
	}
	if agentID != "" {
		agentParam = agentID
	}
	_, err := e.pool.Exec(ctx,
		`UPDATE incidents
		 SET alert_ids = CASE WHEN $2::uuid IS NULL OR $2::uuid = ANY(alert_ids)
		                      THEN alert_ids ELSE array_append(alert_ids, $2::uuid) END,
		     agent_ids = CASE WHEN $3::uuid IS NULL OR $3::uuid = ANY(agent_ids)
		                      THEN agent_ids ELSE array_append(agent_ids, $3::uuid) END,
		     updated_at = NOW()
		 WHERE id = $1::uuid`,
		incidentID, alertParam, agentParam,
	)
	if err != nil {
		slog.Warn("correlation: failed to append alert to incident",
			"incident_id", incidentID, "error", err)
		return
	}
	e.persistIncidentAlerts(ctx, incidentID, []string{alertID})
}

func (e *Engine) fetchIncidentsFromDB(ctx context.Context, limit int) ([]*Incident, error) {
	// Check table existence for graceful degradation
	exists := store.TableIsThere(ctx, e.pool, "incidents")
	if !exists {
		return e.localIncidents(limit), nil
	}

	if limit <= 0 {
		limit = 50
	}
	rows, err := e.pool.Query(ctx,
		// mitre_tactic / mitre_tech は NULL を許す列で、API の作成経路
		// (store.IncidentStore.Insert) と cmd/seed は書かない。string へ直に
		// スキャンすると NULL 1 件で一覧全体が落ちる (#1198)。description も
		// NULL 可（010）なので同じく COALESCE する（store/incidents.go と同じ）。
		`SELECT id, title, COALESCE(description, ''), severity, status,
		        alert_ids, agent_ids, COALESCE(mitre_tactic, ''), COALESCE(mitre_tech, ''), correlation_rule_id,
		        created_at, updated_at
		 FROM incidents ORDER BY created_at DESC LIMIT $1`,
		limit,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch incidents: %w", err)
	}
	defer rows.Close()

	var out []*Incident
	for rows.Next() {
		inc := &Incident{}
		var ruleID *string
		// created_at / updated_at も NULL 可（010 は DEFAULT NOW() だけで NOT NULL
		// が無い）。time.Time へ直に読むと、NULL 1 件で一覧全体が落ちる。
		var createdAt, updatedAt *time.Time
		err := rows.Scan(
			&inc.ID, &inc.Title, &inc.Description, &inc.Severity, &inc.Status,
			&inc.AlertIDs, &inc.AgentIDs, &inc.MITRETactic, &inc.MITRETech, &ruleID,
			&createdAt, &updatedAt,
		)
		if err != nil {
			// 1 行だけ飛ばして続けることはできない。pgx は失敗した Scan で
			// rows を閉じ、ループ後の rows.Err() が同じエラーを返す。以前は
			// ここで continue していたが、実際には全部落ちていた (#1198)。
			return nil, fmt.Errorf("failed to scan incident row: %w", err)
		}
		if ruleID != nil {
			inc.RuleID = *ruleID
		}
		if createdAt != nil {
			inc.CreatedAt = *createdAt
		}
		if updatedAt != nil {
			inc.UpdatedAt = *updatedAt
		}
		out = append(out, inc)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (e *Engine) localIncidents(limit int) []*Incident {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]*Incident, 0, limit)
	for i := len(e.incidents) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, e.incidents[i])
	}
	return out
}

func toSet(slice []string) map[string]struct{} {
	set := make(map[string]struct{}, len(slice))
	for _, v := range slice {
		set[v] = struct{}{}
	}
	return set
}

func appendUnique(slice []string, s string) []string {
	for _, v := range slice {
		if v == s {
			return slice
		}
	}
	return append(slice, s)
}
