package store

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// RuleStore handles detection rule database operations.
type RuleStore struct {
	pool *pgxpool.Pool
}

func NewRuleStore(db *DB) *RuleStore {
	return &RuleStore{pool: db.Pool()}
}

// NewRuleStoreFromPool は *DB を持たない呼び手（api の待機系。
// detection/stateful_standby.go）のための口。server-detect と同じ ListEnabled で読む。
func NewRuleStoreFromPool(pool *pgxpool.Pool) *RuleStore {
	return &RuleStore{pool: pool}
}

// RuleRow mirrors the rules table.
type RuleRow struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	Type              string   `json:"type"`
	Platform          []string `json:"platform"`
	Severity          int      `json:"severity"`
	Content           string   `json:"content"`
	Enabled           bool     `json:"enabled"`
	Source            string   `json:"source"`
	MITRETags         []string `json:"mitre_tags"`
	AutoIsolate       bool     `json:"auto_isolate"`
	AutoKill          bool     `json:"auto_kill"`
	AutoQuarantine    bool     `json:"auto_quarantine"`
	Description       *string  `json:"description,omitempty"`
	FalsePositiveRate float64  `json:"false_positive_rate"`
	// TenantID は持ち主のテナント（段階 2、migration 565）。nil は全テナント共有。
	TenantID  *string   `json:"tenant_id"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// RuleFilter defines filters for listing rules.
type RuleFilter struct {
	Type    string
	Enabled *bool
	Search  string
	// SeverityMin / SeverityMax は重大度（1〜10）の範囲。0 は絞らない。
	SeverityMin int
	SeverityMax int
	// Platform は対象 OS（platform 列は配列）。"" は絞らない。
	Platform string
	Limit    int
	Offset   int
	// VisibleTenant は見せる範囲（段階 2）。値があれば「共有（tenant_id NULL）∪ この
	// テナント」だけを返す。"" は絞らない（運用者の書き出しなど、内部の呼び手だけ）。
	VisibleTenant string
	// SharedOnly は共有のルール（tenant_id NULL）だけを返す。共有のルールを書く運用者の
	// 取り込みが、名前の重複を共有の行の中で判定するためのもの（段階 2）。
	SharedOnly bool
}

// ListEnabled returns all enabled detection rules.
// ruleListWhere builds the WHERE clause and arguments for List.
//
// **切り出してあるのは、検査が本物を呼べるようにするためです。**
// 検査ファイルには同じ組み立ての写しが置いてあり、そちらだけが試されて
// いました。公開はしません —— `List` からしか使わないので、公開すると
// `TestStoreSymbolsAreReachable` の数が増えます。
func ruleListWhere(filter RuleFilter) (string, []interface{}) {
	var conditions []string
	var args []interface{}

	// プレースホルダの番号は args の本数から出します。
	//
	// **別にカウンタを持つと、条件を足したときに片方だけ増やせてしまいます。**
	// 実際、最後の `i++` は誰も読まないまま残っていました（golangci-lint の
	// ineffassign が見つけました）。番号と引数がずれると、SQL は通って
	// 結果だけが違うので、いちばん気づきにくい形です。
	ph := func() string { return fmt.Sprintf("$%d", len(args)+1) }

	if filter.Type != "" {
		conditions = append(conditions, "type = "+ph())
		args = append(args, filter.Type)
	}
	if filter.Enabled != nil {
		conditions = append(conditions, "enabled = "+ph())
		args = append(args, *filter.Enabled)
	}
	if filter.SeverityMin > 0 {
		conditions = append(conditions, "severity >= "+ph())
		args = append(args, filter.SeverityMin)
	}
	if filter.SeverityMax > 0 {
		conditions = append(conditions, "severity <= "+ph())
		args = append(args, filter.SeverityMax)
	}
	if filter.Platform != "" {
		conditions = append(conditions, ph()+" = ANY(platform)")
		args = append(args, filter.Platform)
	}
	if filter.SharedOnly {
		conditions = append(conditions, "tenant_id IS NULL")
	}
	if filter.VisibleTenant != "" {
		conditions = append(conditions, "(tenant_id IS NULL OR tenant_id::text = "+ph()+")")
		args = append(args, strings.ToLower(filter.VisibleTenant))
	}
	if filter.Search != "" {
		p := ph() // 2か所で同じ番号を使うので、append の前に取ります。
		conditions = append(conditions, fmt.Sprintf("(name ILIKE %s OR description ILIKE %s)", p, p))
		args = append(args, "%"+filter.Search+"%")
	}

	where := ""
	if len(conditions) > 0 {
		where = "WHERE " + strings.Join(conditions, " AND ")
	}
	return where, args
}

func (s *RuleStore) ListEnabled(ctx context.Context) ([]*RuleRow, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, name, type, platform, severity, content,
			   enabled, source, mitre_tags,
			   auto_isolate, auto_kill, auto_quarantine,
			   description, false_positive_rate, created_at, updated_at,
			   tenant_id::text
		FROM rules
		WHERE enabled = true
		ORDER BY severity DESC, name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var rules []*RuleRow
	for rows.Next() {
		var r RuleRow
		if err := rows.Scan(
			&r.ID, &r.Name, &r.Type, &r.Platform, &r.Severity, &r.Content,
			&r.Enabled, &r.Source, &r.MITRETags,
			&r.AutoIsolate, &r.AutoKill, &r.AutoQuarantine,
			&r.Description, &r.FalsePositiveRate, &r.CreatedAt, &r.UpdatedAt,
			&r.TenantID,
		); err != nil {
			continue
		}
		rules = append(rules, &r)
	}
	// 部分結果を完全な一覧として返さない（scan_truncation_guard_test.go 参照）
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return rules, nil
}

// List returns rules with optional filtering and pagination.
func (s *RuleStore) List(ctx context.Context, filter RuleFilter) ([]*RuleRow, int, error) {
	where, args := ruleListWhere(filter)
	i := len(args) + 1

	var total int
	if err := s.pool.QueryRow(ctx, "SELECT COUNT(*) FROM rules "+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	limit := filter.Limit
	if limit <= 0 {
		limit = 50
	}

	listQuery := `
		SELECT id, name, type, platform, severity, content,
			   enabled, source, mitre_tags,
			   auto_isolate, auto_kill, auto_quarantine,
			   description, false_positive_rate, created_at, updated_at,
			   tenant_id::text
		FROM rules ` + where + `
		ORDER BY severity DESC, name, id
		LIMIT $` + fmt.Sprintf("%d", i) + ` OFFSET $` + fmt.Sprintf("%d", i+1)

	args = append(args, limit, filter.Offset)
	rows, err := s.pool.Query(ctx, listQuery, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var rules []*RuleRow
	for rows.Next() {
		var r RuleRow
		if err := rows.Scan(
			&r.ID, &r.Name, &r.Type, &r.Platform, &r.Severity, &r.Content,
			&r.Enabled, &r.Source, &r.MITRETags,
			&r.AutoIsolate, &r.AutoKill, &r.AutoQuarantine,
			&r.Description, &r.FalsePositiveRate, &r.CreatedAt, &r.UpdatedAt,
			&r.TenantID,
		); err != nil {
			continue
		}
		rules = append(rules, &r)
	}
	// 部分結果を完全な一覧として返さない（scan_truncation_guard_test.go 参照）
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return rules, total, nil
}

// Get retrieves a single rule by ID.
func (s *RuleStore) Get(ctx context.Context, id string) (*RuleRow, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT id, name, type, platform, severity, content,
			   enabled, source, mitre_tags,
			   auto_isolate, auto_kill, auto_quarantine,
			   description, false_positive_rate, created_at, updated_at,
			   tenant_id::text
		FROM rules WHERE id = $1`, id)

	var r RuleRow
	err := row.Scan(
		&r.ID, &r.Name, &r.Type, &r.Platform, &r.Severity, &r.Content,
		&r.Enabled, &r.Source, &r.MITRETags,
		&r.AutoIsolate, &r.AutoKill, &r.AutoQuarantine,
		&r.Description, &r.FalsePositiveRate, &r.CreatedAt, &r.UpdatedAt,
		&r.TenantID,
	)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// normalizeMITRETags converts raw Sigma tags into ATT&CK technique IDs and drops
// everything that is not a technique.
//
// mitre_tags is compared by exact string on the scoring and attribution paths, so
// "attack.t1059.004" does NOT match "T1059.004": a rule stored that way fires but
// contributes nothing to technique attribution, and its alerts can end up with a
// TACTIC name ("attack.execution") in mitre_technique. Found live 2026-08-03 on 25
// enabled rules — silent, because the rule works and only the attribution is lost.
//
// Normalizing here rather than only in each caller means it holds for every write
// path. The SigmaHQ importer already normalizes, so this is a no-op for it; the
// paths that did not are exactly the ones that produced those 25 rows.
//
// Order is preserved: the first technique tag is treated as a rule's primary
// technique (see detection/sigma_builtins.go), so reordering changes meaning.
// Duplicates created by normalization collapse onto their first occurrence.
func normalizeMITRETags(tags []string) []string {
	if len(tags) == 0 {
		return tags
	}
	out := make([]string, 0, len(tags))
	seen := make(map[string]struct{}, len(tags))
	for _, tag := range tags {
		lower := strings.ToLower(tag)
		norm := tag
		switch {
		case techniqueTagRe.MatchString(lower):
			norm = strings.ToUpper(strings.TrimPrefix(lower, "attack."))
		case strings.HasPrefix(lower, "attack."):
			// A tactic/group/software tag. Not a technique, so it must not sit in a
			// field whose consumers assume technique IDs.
			continue
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out
}

// techniqueTagRe matches Sigma technique tags such as "attack.t1059" and
// "attack.t1059.004".
var techniqueTagRe = regexp.MustCompile(`^attack\.t[0-9]{4}(\.[0-9]{3})?$`)

// Create inserts a new rule.
func (s *RuleStore) Create(ctx context.Context, r *RuleRow) error {
	r.MITRETags = normalizeMITRETags(r.MITRETags)
	_, err := s.pool.Exec(ctx, `
		INSERT INTO rules (
			id, name, type, platform, severity, content,
			enabled, source, mitre_tags,
			auto_isolate, auto_kill, auto_quarantine,
			description, false_positive_rate, created_at, updated_at,
			tenant_id
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, NOW(), NOW(), $15::uuid)`,
		r.ID, r.Name, r.Type, r.Platform, r.Severity, r.Content,
		r.Enabled, r.Source, r.MITRETags,
		r.AutoIsolate, r.AutoKill, r.AutoQuarantine,
		r.Description, r.FalsePositiveRate,
		r.TenantID, // nil は共有（運用者）。テナントの管理者は自テナント（段階 2）
	)
	return err
}

// Update updates an existing rule.
func (s *RuleStore) Update(ctx context.Context, r *RuleRow) error {
	r.MITRETags = normalizeMITRETags(r.MITRETags)
	_, err := s.pool.Exec(ctx, `
		UPDATE rules SET
			name              = $2,
			type              = $3,
			platform          = $4,
			severity          = $5,
			content           = $6,
			enabled           = $7,
			-- Preserve the quarantined⟹disabled invariant (migration 292): editing a
			-- quarantined rule with enabled=true lifts the quarantine rather than
			-- leaving an enabled+quarantined row the CHECK constraint would reject.
			curate_state      = CASE WHEN $7 AND curate_state = 'quarantined' THEN 'enabled' ELSE curate_state END,
			source            = $8,
			mitre_tags        = $9,
			auto_isolate      = $10,
			auto_kill         = $11,
			auto_quarantine   = $12,
			description       = $13,
			false_positive_rate = $14,
			updated_at        = NOW()
		WHERE id = $1`,
		r.ID, r.Name, r.Type, r.Platform, r.Severity, r.Content,
		r.Enabled, r.Source, r.MITRETags,
		r.AutoIsolate, r.AutoKill, r.AutoQuarantine,
		r.Description, r.FalsePositiveRate,
	)
	return err
}

// Delete removes a rule by ID.
func (s *RuleStore) Delete(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, "DELETE FROM rules WHERE id = $1", id)
	return err
}

// Upsert inserts a rule or updates it if a rule with the same ID already exists.
// Returns (true, nil) if a new row was inserted, (false, nil) if updated.
// Community rules (source='sigmahq') are always updated; custom rules are
// never overwritten by a community sync.
//
// ルールパックが引き取った SigmaHQ の規則は取り込まない（false を返す）。パックの行の id は
// DB が振るので、先にパックを読み込んだ環境では id が衝突せず、直す前の版が別の行として
// 増えて両方が鳴る。引き取った印は、パックの本文の行頭にある `id:`（related の中の id は
// 字下げされているので当たらない）。
func (s *RuleStore) Upsert(ctx context.Context, r *RuleRow) (created bool, err error) {
	if r.Source == "sigmahq" {
		var taken bool
		if err := s.pool.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM rules
				WHERE pack_key IS NOT NULL AND tenant_id IS NULL
				  AND content ~ ('(^|\n)id:[ \t]*' || $1::uuid::text)
			)`, r.ID).Scan(&taken); err != nil {
			return false, fmt.Errorf("パックが引き取った規則かを調べる: %w", err)
		}
		if taken {
			return false, nil
		}
	}
	tag, err := s.pool.Exec(ctx, `
		INSERT INTO rules (
			id, name, type, platform, severity, content,
			enabled, source, mitre_tags,
			auto_isolate, auto_kill, auto_quarantine,
			description, false_positive_rate, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, NOW(), NOW())
		ON CONFLICT (id) DO UPDATE SET
			name        = EXCLUDED.name,
			severity    = EXCLUDED.severity,
			content     = EXCLUDED.content,
			mitre_tags  = EXCLUDED.mitre_tags,
			description = EXCLUDED.description,
			updated_at  = NOW()
		WHERE rules.source = 'sigmahq'`,
		r.ID, r.Name, r.Type, r.Platform, r.Severity, r.Content,
		r.Enabled, r.Source, r.MITRETags,
		r.AutoIsolate, r.AutoKill, r.AutoQuarantine,
		r.Description, r.FalsePositiveRate,
	)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// Toggle enables or disables a rule. Enabling a quarantined synced rule would
// otherwise violate the quarantined⟹disabled invariant (migration 292), so an
// explicit enable lifts the quarantine to 'enabled' — an operator override. If the
// rule is still noisy the FP monitor re-quarantines it on the next tick.
func (s *RuleStore) Toggle(ctx context.Context, id string, enabled bool) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE rules
		    SET enabled = $2,
		        curate_state = CASE WHEN $2 AND curate_state = 'quarantined' THEN 'enabled' ELSE curate_state END,
		        updated_at = NOW()
		  WHERE id = $1`,
		id, enabled,
	)
	return err
}

// ─── Notification Store ───────────────────────────────────────

// NotificationStore handles notification channel database operations.
type NotificationStore struct {
	pool *pgxpool.Pool
}

func NewNotificationStore(db *DB) *NotificationStore {
	return &NotificationStore{pool: db.Pool()}
}

type NotifChannelRow struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Type        string            `json:"type"`
	Config      map[string]string `json:"config"`
	Enabled     bool              `json:"enabled"`
	MinSeverity int               `json:"min_severity"`
	TenantID    string            `json:"tenant_id"`
}

// ListChannels returns all notification channels.
func (s *NotificationStore) ListChannels(ctx context.Context) ([]*NotifChannelRow, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, name, type, config, enabled, min_severity, COALESCE(tenant_id::text, '')
		FROM notification_channels
		ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var channels []*NotifChannelRow
	for rows.Next() {
		var ch NotifChannelRow
		var configJSON []byte
		if err := rows.Scan(
			&ch.ID, &ch.Name, &ch.Type, &configJSON, &ch.Enabled, &ch.MinSeverity, &ch.TenantID,
		); err != nil {
			continue
		}
		ch.Config = make(map[string]string)
		if err := json.Unmarshal(configJSON, &ch.Config); err != nil {
			// 設定が読めないチャネルを空の Config のまま返すと、送信先が
			// 空のセンダーが作られ、コンソールでは「有効」に見えたまま
			// アラートごとに送信が失敗します。読めないものは返しません。
			slog.Warn("notification: チャネル設定を解釈できませんでした。このチャネルは無効として扱います",
				"channel", ch.Name, "type", ch.Type, "id", ch.ID, "error", err)
			continue
		}
		channels = append(channels, &ch)
	}
	// 部分結果を完全な一覧として返さない（scan_truncation_guard_test.go 参照）
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return channels, nil
}

// ─── Command Store ────────────────────────────────────────────

// CommandStore dispatches commands to agents via NATS.
type CommandStore struct {
	pool *pgxpool.Pool
	nc   interface{ Publish(string, []byte) error }
}

func NewCommandStore(db *DB, nc interface{ Publish(string, []byte) error }) *CommandStore {
	return &CommandStore{pool: db.Pool(), nc: nc}
}

// IsolateEndpoint sends an isolation command to an agent and updates the DB.
//
// actor は「誰がこの隔離を起こしたか」で、Gatekeeper が response_actions に
// 書くのと同じ値である（isolation.actorOf）。
//
// 以前はここが "ai_agent" を決め打ちしていた。全ての無人隔離はこの1箇所を通る
// ので、**経路にかかわらず agents.isolated_by が常に ai_agent** になっていた。
// 手動隔離も例外ではない——ハンドラが操作者のユーザーIDを書いた直後にこの
// 更新が走り、押した人を消していた。誤隔離の調査で最初に見る列がそれでは、
// 無実の AI トリアージが犯人に見え、本当の経路が視界から外れる。
func (s *CommandStore) IsolateEndpoint(ctx context.Context, agentID, reason, alertID, commandID, actor string) error {
	// Update database
	agentStore := &AgentStore{pool: s.pool}
	if err := agentStore.IsolateAgent(ctx, agentID, reason, actor); err != nil {
		return err
	}

	// Publish command via NATS for delivery to the agent
	type isolateCmd struct {
		AgentID   string `json:"agent_id"`
		CommandID string `json:"command_id"`
		Reason    string `json:"reason"`
		AlertID   string `json:"alert_id"`
	}
	data, err := json.Marshal(isolateCmd{AgentID: agentID, CommandID: commandID, Reason: reason, AlertID: alertID})
	if err != nil {
		return fmt.Errorf("marshal isolate command: %w", err)
	}
	return s.nc.Publish("commands."+agentID+".isolate", data)
}

// KillProcess sends a process kill command.
func (s *CommandStore) KillProcess(ctx context.Context, agentID string, pid uint32, reason, commandID string) error {
	type killCmd struct {
		AgentID   string `json:"agent_id"`
		CommandID string `json:"command_id"`
		PID       uint32 `json:"pid"`
		Reason    string `json:"reason"`
	}
	data, err := json.Marshal(killCmd{AgentID: agentID, CommandID: commandID, PID: pid, Reason: reason})
	if err != nil {
		return fmt.Errorf("marshal kill command: %w", err)
	}
	return s.nc.Publish("commands."+agentID+".kill_process", data)
}

// QuarantineFile sends a file quarantine command.
func (s *CommandStore) QuarantineFile(ctx context.Context, agentID, path, alertID, commandID string) error {
	type quarantineCmd struct {
		AgentID   string `json:"agent_id"`
		CommandID string `json:"command_id"`
		Path      string `json:"path"`
		AlertID   string `json:"alert_id"`
	}
	data, err := json.Marshal(quarantineCmd{AgentID: agentID, CommandID: commandID, Path: path, AlertID: alertID})
	if err != nil {
		return fmt.Errorf("marshal quarantine command: %w", err)
	}
	return s.nc.Publish("commands."+agentID+".quarantine_file", data)
}

// RestoreFile sends a file restore command.
func (s *CommandStore) RestoreFile(ctx context.Context, agentID, quarantineID, restorePath, commandID string) error {
	type restoreCmd struct {
		AgentID      string `json:"agent_id"`
		CommandID    string `json:"command_id"`
		QuarantineID string `json:"quarantine_id"`
		RestorePath  string `json:"restore_path"`
	}
	data, err := json.Marshal(restoreCmd{AgentID: agentID, CommandID: commandID, QuarantineID: quarantineID, RestorePath: restorePath})
	if err != nil {
		return fmt.Errorf("marshal restore command: %w", err)
	}
	return s.nc.Publish("commands."+agentID+".restore_file", data)
}

// DeleteFile は削除しました（2026-10-20）。
//
// `commands.<id>.delete_file` へ publish していましたが、**1 件も端末に
// 届いていませんでした** —— relay に case が無く、購読対象にも無く、
// commandToProto にも case が無く、そもそも**エージェントにファイル削除の
// 受け口がありません**（proto の ServerCommand にその命令が無い）。
//
// それでも publish 自体は成功するので、唯一の呼び出し元（rollback）は
// 「成功」と記録していました。**実機にはファイルが残ったまま、台帳だけが
// 「復元済み」になる**形です。
//
// 取り除く目的は QuarantineFile で果たします（元の場所から移動し、控えが
// 残る。経路は端末まで通っている）。**届かない口を残すより、無い方が安全**
// です —— 残すと次に誰かが使い、また同じ嘘をつきます。

// UnisolateEndpoint removes network isolation from an agent.
func (s *CommandStore) UnisolateEndpoint(ctx context.Context, agentID, reason, commandID string) error {
	type unisolateCmd struct {
		AgentID   string `json:"agent_id"`
		CommandID string `json:"command_id"`
		Reason    string `json:"reason"`
	}
	data, err := json.Marshal(unisolateCmd{AgentID: agentID, CommandID: commandID, Reason: reason})
	if err != nil {
		return fmt.Errorf("marshal unisolate command: %w", err)
	}
	if err := s.nc.Publish("commands."+agentID+".unisolate", data); err != nil {
		return err
	}
	// Update DB isolation status. Delegate to AgentStore.UnisolateAgent so the
	// correct columns are cleared (status='online', isolated_at/reason/by=NULL);
	// the agents table has no boolean `isolated` column.
	agentStore := &AgentStore{pool: s.pool}
	return agentStore.UnisolateAgent(ctx, agentID)
}

// ApplyPolicyPayload is the payload for an apply_policy command.
//
// ★cpu_limit_pct is NOT here any more (order 31, 2026-11-18). It used to ride
// along and the agent logged it as 未対応(受信のみ) on arrival, because there is
// nothing on the endpoint that can honour it: the declared 5% ceiling was
// removed in order 28 after measuring the agent at 5.5-5.6% of one core while
// idle and 31.8-33.0% during a file burst, and order 29 measured that making an
// ETW consumer yield loses events (116,698 across 3 windows) rather than saving
// work. Sending a number the endpoint cannot act on only makes the gap harder
// to see. Measurements: docs/results/live-20261008-windows-file-actor-shelf-overflow.md
// sections 24, 27 and 29; debt ledger P5-38.
//
// ★mem_limit_mb IS here, from order 33 (2026-11-22), and it is the only limit
// on the policy screen that reaches the endpoint. The difference from
// cpu_limit_pct is a mechanism: resource.Throttle forces a GC above the memory
// ceiling, and the endpoint record shows that working — 140 transitions in
// 2 days on ENDPOINT-01, every trip on a real resident size (151-246MB) and every
// recovery inside one 10s tick. The endpoint refuses a value at or below its
// own resident size, because that would not cap anything, it would only force a
// stop-the-world GC every 10 seconds for as long as the policy stands (87 hours
// of exactly that is what #1994 fixed). Section 31; debt ledger P5-39.
type ApplyPolicyPayload struct {
	AgentID         string   `json:"agent_id"`
	PolicyID        string   `json:"policy_id"`
	ScanIntervalMin int      `json:"scan_interval_min"`
	EnabledModules  []string `json:"enabled_modules"`
	// ★**ManagedModules は「このサーバが面倒を見る切り替えの名前」。**
	// EnabledModules は「入っているもの」しか運べないので、受け手は
	// 「入っていない」と「このサーバは知らない」を区別できない。古い端末
	// （この欄を読まない）は EnabledModules だけを見るので挙動は変わらず、
	// 古いサーバ（この欄を送らない）に対して端末は network/dns だけを
	// 面倒を見る集合として扱う —— どちらの向きでも、知らない切り替えを
	// 「切れ」と読んでセンサーを止めることがない（台帳 P5-43）。
	ManagedModules []string `json:"managed_modules,omitempty"`
	MemLimitMB     int      `json:"mem_limit_mb"`
}

// EnqueueApplyPolicy sends an apply_policy command to an agent via NATS.
func (s *CommandStore) EnqueueApplyPolicy(agentID string, payload ApplyPolicyPayload) error {
	payload.AgentID = agentID
	data, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal apply_policy command: %w", err)
	}
	return s.nc.Publish("commands."+agentID+".apply_policy", data)
}

// EnqueueRulesAvailable tells one endpoint that a new rule bundle is published.
//
// 運ぶのは**版だけ**。本文は載せません（量に上限が無く、増えた日に
// コマンドストリームが壊れる。docs/design/ルール配布設計.md 3-1）。
// 端末はこれを受けて `GET /api/v1/agents/:id/rules` を引きに行きます。
//
// **apply_policy に相乗りしません。** エージェントは policy_id が空でない
// 物だけを apply_policy と見なすので落ち、仮に届いても enabled_modules が
// 空だと network/DNS の監視が全台で false になります。
func (s *CommandStore) EnqueueRulesAvailable(agentID, version string) error {
	data, err := json.Marshal(map[string]string{
		"type":                "rules_available",
		"agent_id":            agentID,
		"rule_bundle_version": version,
	})
	if err != nil {
		return fmt.Errorf("marshal rules_available command: %w", err)
	}
	return s.nc.Publish("commands."+agentID+".rules_available", data)
}

// Scan sends a scan command to an agent.
func (s *CommandStore) Scan(ctx context.Context, agentID, scanType, triggeredBy, commandID string) error {
	type scanCmd struct {
		AgentID     string `json:"agent_id"`
		CommandID   string `json:"command_id"`
		ScanType    string `json:"scan_type"`
		TriggeredBy string `json:"triggered_by"`
	}
	data, err := json.Marshal(scanCmd{AgentID: agentID, CommandID: commandID, ScanType: scanType, TriggeredBy: triggeredBy})
	if err != nil {
		return fmt.Errorf("marshal scan command: %w", err)
	}
	return s.nc.Publish("commands."+agentID+".scan", data)
}

// ScanCancel asks the agent to stop the in-flight scan. It reuses the scan
// command with the "__cancel__" target sentinel so no new proto command type
// is needed; the agent cancels its running scan instead of starting one.
func (s *CommandStore) ScanCancel(ctx context.Context, agentID, triggeredBy, commandID string) error {
	type scanCmd struct {
		AgentID     string `json:"agent_id"`
		CommandID   string `json:"command_id"`
		ScanType    string `json:"scan_type"`
		Target      string `json:"target"`
		TriggeredBy string `json:"triggered_by"`
	}
	data, err := json.Marshal(scanCmd{
		AgentID: agentID, CommandID: commandID, ScanType: "full", Target: "__cancel__", TriggeredBy: triggeredBy,
	})
	if err != nil {
		return fmt.Errorf("marshal scan-cancel command: %w", err)
	}
	return s.nc.Publish("commands."+agentID+".scan", data)
}
