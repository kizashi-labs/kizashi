package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// AlertRoutingRule is one row of alert_routing_rules (migration 152).
//
// **送り先は notification_channels の ID です。** migration 152 には
// alert_routing_destinations という別の表もありますが、使いません。送り出しの
// 実装（メール・Webhook・Teams …）・遮断器・送信履歴はすべて
// notification_channels の側にあり、別の宛先表を持つと「送り出しの経路が
// 2 本ある」状態になります（片方だけ直る・片方だけ履歴が残らない）。
// ルーティングは「どのチャンネルへ送るか」を決めるだけの層です。
type AlertRoutingRule struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Priority    int    `json:"priority"`
	// Conditions は notification.RouteConditions の JSON。
	Conditions json.RawMessage `json:"conditions"`
	// ChannelIDs は送り先の notification_channels.id（列は destinations）。
	ChannelIDs    []string   `json:"channel_ids"`
	Enabled       bool       `json:"enabled"`
	MatchCount    int64      `json:"match_count"`
	LastMatchedAt *time.Time `json:"last_matched_at"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

// AlertRoutingRuleInput is what the API writes.
type AlertRoutingRuleInput struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Priority    int             `json:"priority"`
	Conditions  json.RawMessage `json:"conditions"`
	ChannelIDs  []string        `json:"channel_ids"`
	Enabled     bool            `json:"enabled"`
}

// AlertRoutingStore reads and writes alert_routing_rules.
//
// **どのメソッドもテナントを取ります。** 表に RLS は掛かっていないので、
// 絞り込みはここが唯一の境界です（`WHERE tenant_id = $n` を落とすと、
// 他社のルールを読み書きできる）。
type AlertRoutingStore struct {
	pool *pgxpool.Pool
}

// NewAlertRoutingStore creates an AlertRoutingStore.
func NewAlertRoutingStore(pool *pgxpool.Pool) *AlertRoutingStore {
	return &AlertRoutingStore{pool: pool}
}

const alertRoutingCols = `id::text, name, COALESCE(description, ''), priority, conditions, destinations,
	COALESCE(enabled, true), COALESCE(match_count, 0), last_matched_at, created_at, updated_at`

func scanAlertRoutingRule(row pgx.Row) (AlertRoutingRule, error) {
	var r AlertRoutingRule
	var dest []byte
	if err := row.Scan(&r.ID, &r.Name, &r.Description, &r.Priority, &r.Conditions, &dest,
		&r.Enabled, &r.MatchCount, &r.LastMatchedAt, &r.CreatedAt, &r.UpdatedAt); err != nil {
		return r, err
	}
	// 読めない destinations を「送り先なし」に読み替えると、そのルールに一致した
	// アラートは既定へ落ちるだけで黙って動き続けます。誤りとして返します。
	if len(dest) > 0 {
		if err := json.Unmarshal(dest, &r.ChannelIDs); err != nil {
			return r, fmt.Errorf("ルーティングルール %s の destinations を読めません: %w", r.ID, err)
		}
	}
	if r.ChannelIDs == nil {
		r.ChannelIDs = []string{}
	}
	if len(r.Conditions) == 0 {
		r.Conditions = json.RawMessage("{}")
	}
	return r, nil
}

// List returns one tenant's rules in evaluation order (priority, then age).
func (s *AlertRoutingStore) List(ctx context.Context, tenantID string) ([]AlertRoutingRule, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+alertRoutingCols+` FROM alert_routing_rules
		WHERE tenant_id = $1::uuid ORDER BY priority ASC, created_at ASC, id ASC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AlertRoutingRule{}
	for rows.Next() {
		r, err := scanAlertRoutingRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListForRouting is List for the notification path, which has no request
// tenant in its context (it runs from the alert pipeline).
func (s *AlertRoutingStore) ListForRouting(ctx context.Context, tenantID string) ([]AlertRoutingRule, error) {
	return s.List(WithSystemAccess(ctx), tenantID)
}

// Get returns one rule of the tenant.
func (s *AlertRoutingStore) Get(ctx context.Context, tenantID, id string) (AlertRoutingRule, error) {
	r, err := scanAlertRoutingRule(s.pool.QueryRow(ctx, `SELECT `+alertRoutingCols+`
		FROM alert_routing_rules WHERE id::text = $1 AND tenant_id = $2::uuid`, id, tenantID))
	if errors.Is(err, pgx.ErrNoRows) {
		return r, fmt.Errorf("ルーティングルール %s: %w", id, ErrNotFound)
	}
	return r, err
}

func channelIDsJSON(ids []string) []byte {
	if ids == nil {
		ids = []string{}
	}
	b, _ := json.Marshal(ids)
	return b
}

// Create inserts a rule. Priority 0 means "after the last one".
func (s *AlertRoutingStore) Create(ctx context.Context, tenantID string, in AlertRoutingRuleInput) (AlertRoutingRule, error) {
	return scanAlertRoutingRule(s.pool.QueryRow(ctx, `
		INSERT INTO alert_routing_rules (tenant_id, name, description, priority, conditions, destinations, enabled)
		VALUES ($1::uuid, $2, $3,
		        CASE WHEN $4::int > 0 THEN $4::int ELSE
		          (SELECT COALESCE(MAX(priority), 0) + 10 FROM alert_routing_rules WHERE tenant_id = $1::uuid) END,
		        $5, $6, $7)
		RETURNING `+alertRoutingCols,
		tenantID, in.Name, in.Description, in.Priority, []byte(in.Conditions), channelIDsJSON(in.ChannelIDs), in.Enabled))
}

// Update replaces a rule's settings (not its counters).
func (s *AlertRoutingStore) Update(ctx context.Context, tenantID, id string, in AlertRoutingRuleInput) (AlertRoutingRule, error) {
	r, err := scanAlertRoutingRule(s.pool.QueryRow(ctx, `
		UPDATE alert_routing_rules
		   SET name = $3, description = $4,
		       priority = CASE WHEN $5::int > 0 THEN $5::int ELSE priority END,
		       conditions = $6, destinations = $7, enabled = $8, updated_at = NOW()
		 WHERE id::text = $1 AND tenant_id = $2::uuid
		RETURNING `+alertRoutingCols,
		id, tenantID, in.Name, in.Description, in.Priority, []byte(in.Conditions), channelIDsJSON(in.ChannelIDs), in.Enabled))
	if errors.Is(err, pgx.ErrNoRows) {
		return r, fmt.Errorf("ルーティングルール %s: %w", id, ErrNotFound)
	}
	return r, err
}

// Delete removes a rule of the tenant.
func (s *AlertRoutingStore) Delete(ctx context.Context, tenantID, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM alert_routing_rules WHERE id::text = $1 AND tenant_id = $2::uuid`, id, tenantID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("ルーティングルール %s: %w", id, ErrNotFound)
	}
	return nil
}

// Reorder sets priority = 10, 20, 30 … in the given order.
//
// **全部の ID がそのテナントのものでなければ何も変えません。** 一部だけ
// 並べ替わると、評価順が画面の並びとも依頼とも違う状態が残ります。
func (s *AlertRoutingStore) Reorder(ctx context.Context, tenantID string, ids []string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for i, id := range ids {
		tag, err := tx.Exec(ctx, `UPDATE alert_routing_rules SET priority = $3, updated_at = NOW()
			WHERE id::text = $1 AND tenant_id = $2::uuid`, id, tenantID, (i+1)*10)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return fmt.Errorf("ルーティングルール %s: %w", id, ErrNotFound)
		}
	}
	return tx.Commit(ctx)
}

// RecordMatch counts one alert routed by the rule.
func (s *AlertRoutingStore) RecordMatch(ctx context.Context, ruleID string) error {
	_, err := s.pool.Exec(WithSystemAccess(ctx), `UPDATE alert_routing_rules
		SET match_count = COALESCE(match_count, 0) + 1, last_matched_at = NOW() WHERE id::text = $1`, ruleID)
	return err
}

// AlertRouteFacts is what a routing condition can look at, read from alerts.
type AlertRouteFacts struct {
	Severity       int
	RuleKey        string
	RuleName       string
	MitreTechnique string
	AgentID        string
	AgentGroupID   string
	Hostname       string
	TenantID       string
}

// RouteFacts reads the routing facts of one alert.
//
// 規則名は rules.name だけでは足りない。組み込み Sigma（rule_key = builtin:<題名>）と
// ユーザー定義ルール（custom:<id>）のアラートは rule_id を持たないので、本番の
// 通知（AlertPipeline が渡す RuleName）と同じ名前をここで組み立てる。そうしないと
// ドライランだけ rule_names の条件に当たらず、本番と違う答えを返す。 found=false means alertID
// is not an alert row (CSPM, playbook text, …) — not an error.
func (s *AlertRoutingStore) RouteFacts(ctx context.Context, alertID string) (AlertRouteFacts, bool, error) {
	var f AlertRouteFacts
	// ★主キーで引く（`a.id::text = $1` は alerts を毎回全部読む。台帳 P4-39）。
	// UUID として読めない値は、以前と同じく「アラートの行ではない」。
	id, isUUID := AlertIDAsUUID(alertID)
	if !isUUID {
		return f, false, nil
	}
	err := s.pool.QueryRow(WithSystemAccess(ctx), `
		SELECT a.severity, COALESCE(a.rule_key, ''),
		       COALESCE(NULLIF(r.name, ''), NULLIF(car.name, ''),
		                CASE WHEN a.rule_key LIKE 'builtin:%' THEN substr(a.rule_key, 9) END, ''),
		       COALESCE(a.mitre_technique, ''),
		       COALESCE(a.agent_id::text, ''), COALESCE(ag.group_id::text, ''), COALESCE(ag.hostname, ''),
		       COALESCE(ag.tenant_id::text, a.tenant_id::text, '')
		  FROM alerts a
		  LEFT JOIN agents ag ON ag.id = a.agent_id
		  LEFT JOIN rules r ON r.id = a.rule_id
		  LEFT JOIN custom_alert_rules car ON a.rule_key = 'custom:' || car.id::text
		 WHERE a.id = $1::uuid`, id.String()).Scan(
		&f.Severity, &f.RuleKey, &f.RuleName, &f.MitreTechnique, &f.AgentID, &f.AgentGroupID, &f.Hostname, &f.TenantID)
	if errors.Is(err, pgx.ErrNoRows) {
		return f, false, nil
	}
	if err != nil {
		return f, false, err
	}
	return f, true, nil
}

// RoutingStats summarises the tenant's routing for the console.
type RoutingStats struct {
	Rules        int        `json:"rules"`
	EnabledRules int        `json:"enabled_rules"`
	MatchedTotal int64      `json:"matched_total"`
	LastMatched  *time.Time `json:"last_matched_at"`
	Sent24h      int64      `json:"sent_24h"`
	Failed24h    int64      `json:"failed_24h"`
}

// Stats counts the tenant's rules and its notification outcomes of the last 24h.
//
// 送信の成否は notification_history（Dispatcher が送るたびに書く）から数えます。
// ルーティングで送り先が変わっても、送り出しと記録は同じ経路を通るので、
// ここで数える件数にはルーティングされた分も既定の分も入ります。
func (s *AlertRoutingStore) Stats(ctx context.Context, tenantID string) (RoutingStats, error) {
	var st RoutingStats
	if err := s.pool.QueryRow(ctx, `
		SELECT COUNT(*), COUNT(*) FILTER (WHERE COALESCE(enabled, true)),
		       COALESCE(SUM(match_count), 0), MAX(last_matched_at)
		  FROM alert_routing_rules WHERE tenant_id = $1::uuid`, tenantID).Scan(
		&st.Rules, &st.EnabledRules, &st.MatchedTotal, &st.LastMatched); err != nil {
		return st, err
	}
	if err := s.pool.QueryRow(ctx, `
		SELECT COUNT(*) FILTER (WHERE status = 'sent'), COUNT(*) FILTER (WHERE status = 'failed')
		  FROM notification_history
		 WHERE tenant_id = $1::uuid AND sent_at > NOW() - INTERVAL '24 hours'`, tenantID).Scan(
		&st.Sent24h, &st.Failed24h); err != nil {
		return st, err
	}
	return st, nil
}
