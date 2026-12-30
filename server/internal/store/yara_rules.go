package store

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// YARARule mirrors the yara_rules table.
type YARARule struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Content     string   `json:"content"`
	Tags        []string `json:"tags"`
	Enabled     bool     `json:"enabled"`
	Severity    string   `json:"severity"`
	// Category は集計（GetStats）が数える列と同じもの。一覧が返さないと、
	// 画面はタグから推して別の数え方になる（#2290 のレビュー）。
	Category       string  `json:"category"`
	LastMatchCount int     `json:"last_match_count"`
	LastMatchedAt  *string `json:"last_matched_at,omitempty"`
	CreatedBy      *string `json:"created_by,omitempty"`
	CreatedAt      string  `json:"created_at"`
	UpdatedAt      string  `json:"updated_at"`
}

// YARAStore handles yara_rules database operations.
type YARAStore struct {
	pool *pgxpool.Pool
}

// NewYARAStore creates a new YARAStore.
func NewYARAStore(pool *pgxpool.Pool) *YARAStore {
	return &YARAStore{pool: pool}
}

const yaraSelectCols = `
	id, name, COALESCE(description, ''),
	content, tags, enabled, severity, COALESCE(category, 'malware'),
	last_match_count, last_matched_at,
	created_by,
	created_at, updated_at`

func scanYARARule(row pgx.Row) (*YARARule, error) {
	var r YARARule
	var createdAt, updatedAt time.Time
	var lastMatchedAt *time.Time
	var createdBy *string
	err := row.Scan(
		&r.ID, &r.Name, &r.Description,
		&r.Content, &r.Tags, &r.Enabled, &r.Severity, &r.Category,
		&r.LastMatchCount, &lastMatchedAt,
		&createdBy,
		&createdAt, &updatedAt,
	)
	if err != nil {
		return nil, err
	}
	r.CreatedAt = createdAt.Format(time.RFC3339)
	r.UpdatedAt = updatedAt.Format(time.RFC3339)
	if lastMatchedAt != nil {
		s := lastMatchedAt.Format(time.RFC3339)
		r.LastMatchedAt = &s
	}
	r.CreatedBy = createdBy
	if r.Tags == nil {
		r.Tags = []string{}
	}
	return &r, nil
}

// YARAListFilter holds optional filters for listing YARA rules.
type YARAListFilter struct {
	Search   string
	Severity string
	Enabled  *bool
	Limit    int
	Offset   int
}

// EscapeLikePattern は LIKE / ILIKE の特殊文字（`\`・`%`・`_`）を `\` で
// エスケープする。`ESCAPE '\'` と組で使い、値は必ずパラメータで渡すこと。
func EscapeLikePattern(s string) string {
	return likeEscaper.Replace(s)
}

var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// List returns YARA rules with optional filtering and pagination.
func (s *YARAStore) List(ctx context.Context, f YARAListFilter) ([]*YARARule, int, error) {
	if f.Limit <= 0 {
		f.Limit = 50
	}
	if f.Limit > 200 {
		f.Limit = 200
	}

	where := "WHERE 1=1"
	args := []interface{}{}
	idx := 1

	if search := strings.TrimSpace(f.Search); search != "" {
		// 利用者の入力は文字どおりに一致させる。`%` と `_` をワイルドカードとして
		// 通すと「test_rule」が「testXrule」にも当たり、`%` 1 文字で全件が返る。
		where += fmt.Sprintf(` AND (name ILIKE $%d ESCAPE '\' OR description ILIKE $%d ESCAPE '\')`, idx, idx+1)
		pattern := "%" + EscapeLikePattern(search) + "%"
		args = append(args, pattern, pattern)
		idx += 2
	}
	if f.Severity != "" {
		where += fmt.Sprintf(" AND severity = $%d", idx)
		args = append(args, f.Severity)
		idx++
	}
	if f.Enabled != nil {
		where += fmt.Sprintf(" AND enabled = $%d", idx)
		args = append(args, *f.Enabled)
		idx++
	}

	var total int
	err := s.pool.QueryRow(ctx, "SELECT COUNT(*) FROM yara_rules "+where, args...).Scan(&total)
	if err != nil {
		return nil, 0, fmt.Errorf("yara_rules count: %w", err)
	}

	args = append(args, f.Limit, f.Offset)
	rows, err := s.pool.Query(ctx, fmt.Sprintf(
		"SELECT %s FROM yara_rules %s ORDER BY enabled DESC, updated_at DESC LIMIT $%d OFFSET $%d",
		yaraSelectCols, where, idx, idx+1,
	), args...)
	if err != nil {
		return nil, 0, fmt.Errorf("yara_rules list: %w", err)
	}
	defer rows.Close()

	var rules []*YARARule
	for rows.Next() {
		r, err := scanYARARule(rows)
		if err != nil {
			continue
		}
		rules = append(rules, r)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	if rules == nil {
		rules = []*YARARule{}
	}
	return rules, total, nil
}

// Get returns a single YARA rule by ID.
func (s *YARAStore) Get(ctx context.Context, id string) (*YARARule, error) {
	row := s.pool.QueryRow(ctx, fmt.Sprintf(
		"SELECT %s FROM yara_rules WHERE id = $1", yaraSelectCols,
	), id)
	r, err := scanYARARule(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("yara rule not found: %s", id)
		}
		return nil, fmt.Errorf("yara_rules get: %w", err)
	}
	return r, nil
}

// UpsertYARARuleInput holds fields for upserting a YARA rule by name (used by GitHub sync).
type UpsertYARARuleInput struct {
	Name        string
	Description string
	Content     string
	Tags        []string
	Enabled     bool
	Severity    string
	Category    string
}

// Upsert inserts a new YARA rule or updates an existing one matched by name.
// Uses ON CONFLICT DO UPDATE for atomic operation (requires yara_rules_name_unique constraint).
// Returns true if a new rule was created, false if an existing rule was updated.
//
// **既にある印は消さない**（既存の tags ＋ 渡した tags、重複なし・先に在った順）。
// 同期は api の起動のたびと一定の間隔で走る（scheduler.YARASyncScheduler）。
// 以前は丸ごと置き換えていたので、運用者が画面で付けた `memory`（常時の
// メモリ走査に載せる印）は api を再起動するたびに消えていた。代わりに、作者が
// 見出しから外した印は残り続ける（消える害の方が重い）。
func (s *YARAStore) Upsert(ctx context.Context, in UpsertYARARuleInput) (created bool, err error) {
	if in.Tags == nil {
		in.Tags = []string{}
	}
	if in.Severity == "" {
		in.Severity = "medium"
	}

	// Check existence before upsert to determine created vs updated.
	// **読めなかった空文字は「新規」に倒れます。** 呼び出し側はそれを
	// 「作成しました」として利用者に返します。行が無いのは別（本当に
	// 新規）なので、そこは通します。
	var existingID string
	if err := s.pool.QueryRow(ctx, `SELECT id FROM yara_rules WHERE name = $1`, in.Name).
		Scan(&existingID); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return false, fmt.Errorf("既存のYARAルールを確認できません: %w", err)
	}
	isNew := existingID == ""

	cat := in.Category
	if cat == "" {
		cat = "malware"
	}

	_, err = s.pool.Exec(ctx, `
		INSERT INTO yara_rules (name, description, content, tags, enabled, severity, category)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (name) DO UPDATE SET
			description = EXCLUDED.description,
			content     = EXCLUDED.content,
			tags        = ARRAY(
				SELECT t FROM unnest(yara_rules.tags || EXCLUDED.tags) WITH ORDINALITY AS u(t, o)
				GROUP BY t ORDER BY min(o)),
			severity    = EXCLUDED.severity,
			category    = EXCLUDED.category,
			updated_at  = NOW(),
			enabled     = CASE WHEN EXCLUDED.enabled THEN TRUE ELSE yara_rules.enabled END`,
		in.Name, in.Description, in.Content, in.Tags, in.Enabled, in.Severity, cat,
	)
	if err != nil {
		return false, fmt.Errorf("yara_rules upsert: %w", err)
	}
	return isNew, nil
}

// CreateYARARuleInput holds fields for creating a new YARA rule.
type CreateYARARuleInput struct {
	Name        string
	Description string
	Content     string
	Tags        []string
	Enabled     bool
	Severity    string
	Category    string // 空なら malware（列の既定と同じ）
	CreatedBy   *string
}

// Create inserts a new YARA rule and returns the created record.
func (s *YARAStore) Create(ctx context.Context, in CreateYARARuleInput) (*YARARule, error) {
	if in.Tags == nil {
		in.Tags = []string{}
	}
	if in.Severity == "" {
		in.Severity = "medium"
	}

	if in.Category == "" {
		in.Category = "malware"
	}

	row := s.pool.QueryRow(ctx, fmt.Sprintf(`
		INSERT INTO yara_rules (name, description, content, tags, enabled, severity, created_by, category)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING %s`, yaraSelectCols),
		in.Name, in.Description, in.Content, in.Tags, in.Enabled, in.Severity, in.CreatedBy, in.Category,
	)
	r, err := scanYARARule(row)
	if err != nil {
		return nil, fmt.Errorf("yara_rules create: %w", err)
	}
	return r, nil
}

// UpdateYARARuleInput holds fields for updating a YARA rule.
type UpdateYARARuleInput struct {
	Name        string
	Description string
	Content     string
	Tags        []string
	Enabled     bool
	Severity    string
	Category    string // 空なら変えない
}

// Update modifies an existing YARA rule and returns the updated record.
func (s *YARAStore) Update(ctx context.Context, id string, in UpdateYARARuleInput) (*YARARule, error) {
	if in.Tags == nil {
		in.Tags = []string{}
	}

	row := s.pool.QueryRow(ctx, fmt.Sprintf(`
		UPDATE yara_rules SET
			name        = $2,
			description = $3,
			content     = $4,
			tags        = $5,
			enabled     = $6,
			severity    = $7,
			category    = COALESCE(NULLIF($8, ''), category),
			updated_at  = NOW()
		WHERE id = $1
		RETURNING %s`, yaraSelectCols),
		id, in.Name, in.Description, in.Content, in.Tags, in.Enabled, in.Severity, in.Category,
	)
	r, err := scanYARARule(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("yara rule not found: %s", id)
		}
		return nil, fmt.Errorf("yara_rules update: %w", err)
	}
	return r, nil
}

// Delete removes a YARA rule by ID.
func (s *YARAStore) Delete(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM yara_rules WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("yara_rules delete: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("yara rule not found: %s", id)
	}
	return nil
}

// DisableWithdrawnImports は、同期が取り込んだ行（created_by が空）のうち、
// 名前が names にある有効な行を無効にし、無効にした名前を返す。
//
// 使うのは同期だけ: 作者が公開ルールの中で注記にして無効化したルール
// （sync.commentedOutRuleNames）。Upsert は有効を無効へ倒さない（運用者の
// 判断を消さないため）ので、取り込んだ後に作者が取り下げたルールは、これを
// 通さないと有効のまま配られ続ける。**運用者が自分で作った行（created_by あり）
// には触らない。**
func (s *YARAStore) DisableWithdrawnImports(ctx context.Context, names []string) ([]string, error) {
	if len(names) == 0 {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx, `
		UPDATE yara_rules SET enabled = false, updated_at = NOW()
		WHERE name = ANY($1) AND enabled AND created_by IS NULL
		RETURNING name`, names)
	if err != nil {
		return nil, fmt.Errorf("yara_rules disable withdrawn: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, fmt.Errorf("yara_rules disable withdrawn: %w", err)
		}
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("yara_rules disable withdrawn: %w", err)
	}
	sort.Strings(out)
	return out, nil
}

// Toggle flips the enabled state of a YARA rule.
func (s *YARAStore) Toggle(ctx context.Context, id string) (*YARARule, error) {
	row := s.pool.QueryRow(ctx, fmt.Sprintf(`
		UPDATE yara_rules SET enabled = NOT enabled, updated_at = NOW()
		WHERE id = $1
		RETURNING %s`, yaraSelectCols), id)
	r, err := scanYARARule(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("yara rule not found: %s", id)
		}
		return nil, fmt.Errorf("yara_rules toggle: %w", err)
	}
	return r, nil
}

// ListEnabled returns all enabled YARA rules for agent distribution.
// NOTE: Actual YARA scanning on the agent side would require the go-yara library
// (which uses cgo against the YARA C library). This endpoint distributes rule
// content so a future cgo-capable agent build can compile and run them.
func (s *YARAStore) ListEnabled(ctx context.Context) ([]*YARARule, error) {
	rows, err := s.pool.Query(ctx, fmt.Sprintf(
		"SELECT %s FROM yara_rules WHERE enabled = true ORDER BY created_at", yaraSelectCols,
	))
	if err != nil {
		return nil, fmt.Errorf("yara_rules list_enabled: %w", err)
	}
	defer rows.Close()

	var rules []*YARARule
	for rows.Next() {
		r, err := scanYARARule(rows)
		if err != nil {
			// **読めない行を飛ばさない。** 画面の「公開の状態」はこの一覧から
			// 版を計算する。1 行落ちれば別の版になり、公開済みなのに
			// 「未公開の変更あり」と言う（台帳 P4-21・P4-23 の読み落とし）。
			return nil, fmt.Errorf("yara_rules list_enabled scan: %w", err)
		}
		rules = append(rules, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if rules == nil {
		rules = []*YARARule{}
	}
	return rules, nil
}

// RecordMatchesByName は、端末の走査結果（POST /agents/:id/scan-results）で
// 当たった規則の名前ごとに、マッチ回数を足します。返り値は数えた規則の数。
//
// ★**この経路ができるまで、マッチ回数は常に 0 でした。** 列を増やすのは
// RecordMatch（POST /yara-rules/:id/match）だけで、それを呼ぶエージェントは
// ありません。走査結果はアラートと対応履歴にだけ残り、規則の行には
// 届いていませんでした（2026-12-08）。
//
// 名前で引くのは、端末が送るのが YARA の規則名（`rule X` の X）だからです。
// 同期した規則の name はその識別子そのもので、name は一意です（248）。
// 表に無い名前（エージェントに直書きの規則など）は数えません。
//
// ★**updated_at は動かしません。** 規則の中身は変わっていないので、
// 「更新された規則」に見せないためです。
func (s *YARAStore) RecordMatchesByName(ctx context.Context, counts map[string]int) (int, error) {
	if len(counts) == 0 {
		return 0, nil
	}
	names := make([]string, 0, len(counts))
	ns := make([]int32, 0, len(counts))
	for name, n := range counts {
		if name == "" || n <= 0 {
			continue
		}
		names = append(names, name)
		ns = append(ns, int32(min(n, math.MaxInt32))) // #nosec G115 -- 上で上限に丸めた
	}
	if len(names) == 0 {
		return 0, nil
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE yara_rules AS r
		SET last_match_count = r.last_match_count + v.n,
		    last_matched_at  = NOW()
		FROM unnest($1::text[], $2::int[]) AS v(name, n)
		WHERE r.name = v.name`, names, ns)
	if err != nil {
		return 0, fmt.Errorf("yara_rules record_matches_by_name: %w", err)
	}
	return int(tag.RowsAffected()), nil
}

// RecordMatch increments the match counter and updates last_matched_at.
func (s *YARAStore) RecordMatch(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE yara_rules
		SET last_match_count = last_match_count + 1,
		    last_matched_at  = NOW(),
		    updated_at       = NOW()
		WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("yara_rules record_match: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("yara rule not found: %s", id)
	}
	return nil
}
