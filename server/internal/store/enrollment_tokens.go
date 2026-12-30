package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// 期限と回数の付いた登録トークン（migration 521）。
//
// 旧来の settings.enrollment_token は 1 本きりで、期限も回数の上限も無く、
// 全テナントで共有だった。取り込み口はインターネットに開いているので、それを
// 知る者は何台でも端末を登録して CA の署名した証明書を受け取れた。
// ここのトークンは 1 本ずつ発行し、期限と回数を必ず持ち、失効できる。
// 表に置くのは SHA-256 だけで、平文は発行の応答で 1 回だけ返す。

// EnrollmentTokenPrefix marks a per-issue enrollment token. Anything without it
// is checked against the legacy settings.enrollment_token (a UUID).
//
// 接頭辞で見分けるのは、旧トークンと新トークンの照合を取り違えないため
// （旧トークンは UUID なのでこの接頭辞で始まることはない）。また、漏れた
// ときに何の秘密かを grep や秘密検知で見つけやすくする。
const EnrollmentTokenPrefix = "edr_et_"

// Defaults and bounds for issuing. The bounds keep a typo ("1000 days") from
// recreating the unlimited global token this replaces.
const (
	DefaultEnrollmentTokenTTL     = 24 * time.Hour
	MaxEnrollmentTokenTTL         = 30 * 24 * time.Hour
	DefaultEnrollmentTokenMaxUses = 1
	MaxEnrollmentTokenMaxUses     = 1000
)

// Reasons a token is refused. Each wraps ErrInvalidEnrollmentToken, so callers
// that only care "refused or not" keep working; the reason is for the log and
// the error the operator reads.
var (
	ErrEnrollmentTokenExpired   = fmt.Errorf("%w: 期限が切れています", ErrInvalidEnrollmentToken)
	ErrEnrollmentTokenExhausted = fmt.Errorf("%w: 使用回数の上限に達しています", ErrInvalidEnrollmentToken)
	ErrEnrollmentTokenRevoked   = fmt.Errorf("%w: 失効しています", ErrInvalidEnrollmentToken)
	ErrLegacyEnrollmentDisabled = fmt.Errorf("%w: 共通の登録トークンは停止されています", ErrInvalidEnrollmentToken)
)

// ErrEnrollmentTokenParams: the requested lifetime, use count or label is out
// of range. Nothing was issued.
var ErrEnrollmentTokenParams = errors.New("登録トークンの指定が範囲外です")

// legacyEnrollmentUntilKey is the settings key holding the deadline (RFC 3339)
// after which the legacy settings.enrollment_token is no longer accepted.
// Absent or empty: no deadline (the token keeps working, as before migration 521).
const legacyEnrollmentUntilKey = "enrollment_token_legacy_until"

// EnrollmentToken is one issued token as the console sees it. The plaintext is
// never stored, so it is not here.
type EnrollmentToken struct {
	ID         string     `json:"id"`
	Label      string     `json:"label"`
	CreatedBy  string     `json:"created_by"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	MaxUses    int        `json:"max_uses"`
	UseCount   int        `json:"use_count"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	RevokedBy  string     `json:"revoked_by,omitempty"`
	// Status is derived: active / expired / exhausted / revoked.
	Status string `json:"status"`
}

func (t *EnrollmentToken) deriveStatus(now time.Time) {
	switch {
	case t.RevokedAt != nil:
		t.Status = "revoked"
	case !now.Before(t.ExpiresAt):
		t.Status = "expired"
	case t.UseCount >= t.MaxUses:
		t.Status = "exhausted"
	default:
		t.Status = "active"
	}
}

// AuditActor is who did something, for the audit_logs row the store writes in
// the same transaction as the change.
type AuditActor struct {
	UserID string
	IP     string
}

func hashEnrollmentToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// insertAudit writes an audit_logs row inside tx (through the same INSERT as
// AuditStore.Insert). Failing to write it fails the whole change: an issue,
// use or revocation that left no record is exactly what this table exists to
// prevent. user_email stays empty, as for every semantic row: the audit list
// resolves it from users at read time.
func insertAudit(ctx context.Context, tx pgx.Tx, actor AuditActor, action, resourceID string, details map[string]interface{}) error {
	if err := insertAuditLog(ctx, tx, &AuditLog{
		UserID:     actor.UserID,
		Action:     action,
		ResourceID: resourceID,
		IPAddress:  actor.IP,
		StatusCode: 200,
		Details:    details,
	}); err != nil {
		return fmt.Errorf("監査ログを書けません: %w", err)
	}
	return nil
}

// IssueEnrollmentToken creates a token valid for ttl and maxUses enrollments
// and returns its plaintext (the only time it exists outside the caller's
// hands) together with the stored record. Zero ttl / maxUses take the defaults.
func (s *AgentStore) IssueEnrollmentToken(ctx context.Context, actor AuditActor, label string, ttl time.Duration, maxUses int) (string, *EnrollmentToken, error) {
	if ttl == 0 {
		ttl = DefaultEnrollmentTokenTTL
	}
	if maxUses == 0 {
		maxUses = DefaultEnrollmentTokenMaxUses
	}
	if ttl < time.Minute || ttl > MaxEnrollmentTokenTTL {
		return "", nil, fmt.Errorf("%w: 有効期間は 1 分から %d 日のあいだで指定してください", ErrEnrollmentTokenParams, int(MaxEnrollmentTokenTTL/(24*time.Hour)))
	}
	if maxUses < 1 || maxUses > MaxEnrollmentTokenMaxUses {
		return "", nil, fmt.Errorf("%w: 使用回数は 1 から %d のあいだで指定してください", ErrEnrollmentTokenParams, MaxEnrollmentTokenMaxUses)
	}
	label = strings.TrimSpace(label)
	if len(label) > 200 {
		return "", nil, fmt.Errorf("%w: ラベルが長すぎます（200 文字まで）", ErrEnrollmentTokenParams)
	}

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, fmt.Errorf("トークンを生成できません: %w", err)
	}
	// base64url（パディング無し）はインストーラの token の検査
	// （handlers.installerTokenRe）を通り、シェルでもクォートを要さない。
	plain := EnrollmentTokenPrefix + base64.RawURLEncoding.EncodeToString(raw)

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	t := &EnrollmentToken{Label: label, CreatedBy: actor.UserID, MaxUses: maxUses}
	err = tx.QueryRow(ctx, `
		INSERT INTO agent_enrollment_tokens (token_sha256, label, created_by, expires_at, max_uses)
		VALUES ($1, $2, $3, NOW() + $4::interval, $5)
		RETURNING id::text, created_at, expires_at`,
		hashEnrollmentToken(plain), label, actor.UserID, fmt.Sprintf("%d seconds", int64(ttl/time.Second)), maxUses,
	).Scan(&t.ID, &t.CreatedAt, &t.ExpiresAt)
	if err != nil {
		return "", nil, fmt.Errorf("登録トークンを保存できません: %w", err)
	}
	if err := insertAudit(ctx, tx, actor, "enrollment_token_issue", t.ID, map[string]interface{}{
		"label":      label,
		"expires_at": t.ExpiresAt,
		"max_uses":   maxUses,
	}); err != nil {
		return "", nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", nil, err
	}
	t.deriveStatus(time.Now())
	return plain, t, nil
}

// ListEnrollmentTokens returns issued tokens, newest first. Inactive ones
// (expired, exhausted, revoked) are included only when includeInactive.
func (s *AgentStore) ListEnrollmentTokens(ctx context.Context, includeInactive bool) ([]EnrollmentToken, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, label, created_by, created_at, expires_at, max_uses, use_count,
		       last_used_at, revoked_at, COALESCE(revoked_by, '')
		FROM agent_enrollment_tokens
		WHERE $1 OR (revoked_at IS NULL AND expires_at > NOW() AND use_count < max_uses)
		ORDER BY created_at DESC
		LIMIT 500`, includeInactive)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := time.Now()
	out := []EnrollmentToken{}
	for rows.Next() {
		var t EnrollmentToken
		if err := rows.Scan(&t.ID, &t.Label, &t.CreatedBy, &t.CreatedAt, &t.ExpiresAt, &t.MaxUses,
			&t.UseCount, &t.LastUsedAt, &t.RevokedAt, &t.RevokedBy); err != nil {
			return nil, err
		}
		t.deriveStatus(now)
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// RevokeEnrollmentToken stops a token from being used again. found is false
// when no token has that ID; revoking an already revoked token is a no-op that
// reports found=true and writes no second audit row.
func (s *AgentStore) RevokeEnrollmentToken(ctx context.Context, actor AuditActor, id string) (found bool, err error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var label string
	var useCount int
	err = tx.QueryRow(ctx, `
		UPDATE agent_enrollment_tokens
		SET revoked_at = NOW(), revoked_by = $2
		WHERE id::text = $1 AND revoked_at IS NULL
		RETURNING label, use_count`, id, actor.UserID).Scan(&label, &useCount)
	if errors.Is(err, pgx.ErrNoRows) {
		var exists bool
		if err := tx.QueryRow(ctx,
			`SELECT EXISTS (SELECT 1 FROM agent_enrollment_tokens WHERE id::text = $1)`, id).Scan(&exists); err != nil {
			return false, err
		}
		return exists, nil
	}
	if err != nil {
		return false, err
	}
	if err := insertAudit(ctx, tx, actor, "enrollment_token_revoke", id, map[string]interface{}{
		"label":     label,
		"use_count": useCount,
	}); err != nil {
		return false, err
	}
	return true, tx.Commit(ctx)
}

// EnrollmentTokenAgent is one endpoint that enrolled with an issued token.
//
// The agent columns are nil when the agents row is not there (yet): the use is
// recorded when the certificate is signed, before ingestion writes the row.
type EnrollmentTokenAgent struct {
	AgentID      string     `json:"agent_id"`
	UsedAt       time.Time  `json:"used_at"`
	Hostname     *string    `json:"hostname"`
	OSType       *string    `json:"os_type"`
	AgentVersion *string    `json:"agent_version"`
	Status       *string    `json:"status"`
	LastSeen     *time.Time `json:"last_seen"`
}

// EnrollmentTokenAgents lists the endpoints that enrolled with the issued token
// id, oldest first. found is false when no token has that id.
//
// **展開ウィザードの「接続を確認」はこれで答える（見直し B4）。** 以前は
// /agents を引いて 1 台でもあれば成功にしていたので、既に居る端末を
// 「いま入れた端末」として見せていた。この表（migration 521）はトークンと
// 端末を署名の時点で結ぶので、このトークンで入った端末だけが返る。
func (s *AgentStore) EnrollmentTokenAgents(ctx context.Context, id string) (found bool, agents []EnrollmentTokenAgent, err error) {
	if err := s.pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM agent_enrollment_tokens WHERE id::text = $1)`, id).Scan(&found); err != nil {
		return false, nil, err
	}
	if !found {
		return false, nil, nil
	}
	rows, err := s.pool.Query(ctx, `
		SELECT u.agent_id, u.used_at, a.hostname, a.os_type, a.agent_version, a.status, a.last_seen
		  FROM agent_enrollment_token_uses u
		  LEFT JOIN agents a ON a.id::text = u.agent_id
		 WHERE u.token_id::text = $1
		 ORDER BY u.used_at
		 LIMIT 500`, id)
	if err != nil {
		return true, nil, err
	}
	defer rows.Close()
	agents = []EnrollmentTokenAgent{}
	for rows.Next() {
		var a EnrollmentTokenAgent
		if err := rows.Scan(&a.AgentID, &a.UsedAt, &a.Hostname, &a.OSType, &a.AgentVersion, &a.Status, &a.LastSeen); err != nil {
			return true, nil, err
		}
		agents = append(agents, a)
	}
	if err := rows.Err(); err != nil {
		return true, nil, err
	}
	return true, agents, nil
}

// enrollmentTokenRow is what checking a token needs.
type enrollmentTokenRow struct {
	id        string
	label     string
	expiresAt time.Time
	maxUses   int
	useCount  int
	revoked   bool
	// usedByKey: this public key already consumed a use of the token (a retry).
	usedByKey bool
}

// refusal returns why the token cannot be used by the key the row was read
// for, or nil. Revocation and expiry refuse even a retry by a key that already
// used the token: a revoked token must stop everything at once.
func (r *enrollmentTokenRow) refusal(now time.Time) error {
	switch {
	case r.revoked:
		return ErrEnrollmentTokenRevoked
	case !now.Before(r.expiresAt):
		return ErrEnrollmentTokenExpired
	case r.usedByKey:
		return nil
	case r.useCount >= r.maxUses:
		return ErrEnrollmentTokenExhausted
	}
	return nil
}

const enrollmentTokenSelect = `
	SELECT t.id::text, t.label, t.expires_at, t.max_uses, t.use_count, t.revoked_at IS NOT NULL,
	       EXISTS (SELECT 1 FROM agent_enrollment_token_uses u
	               WHERE u.token_id = t.id AND u.pubkey_sha256 = $2 AND $2 <> '')
	FROM agent_enrollment_tokens t
	WHERE t.token_sha256 = $1`

func scanEnrollmentToken(row pgx.Row) (*enrollmentTokenRow, error) {
	var r enrollmentTokenRow
	err := row.Scan(&r.id, &r.label, &r.expiresAt, &r.maxUses, &r.useCount, &r.revoked, &r.usedByKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrInvalidEnrollmentToken
	}
	if err != nil {
		return nil, fmt.Errorf("トークン検証失敗: %w", err)
	}
	return &r, nil
}

// verifyIssuedEnrollmentToken checks a per-issue token without consuming it.
func (s *AgentStore) verifyIssuedEnrollmentToken(ctx context.Context, token, pubKeySHA256 string) error {
	r, err := scanEnrollmentToken(s.pool.QueryRow(ctx, enrollmentTokenSelect,
		hashEnrollmentToken(token), pubKeySHA256))
	if err != nil {
		return err
	}
	return r.refusal(time.Now())
}

// EnrollmentTokenAgentFor は、発行したトークン（edr_et_）をこの鍵で既に
// 使った端末の ID を返す（無ければ空）。読むだけで、使用を記録しない。
//
// 同じ鍵の再試行（応答が届かなかった端末）は consumeEnrollmentToken が
// 1 回目の ID を返すので、**新しい行は作らない**。Free の台数の上限は
// それを知らないと、最後の 1 席を取った端末の再試行を「もう 1 台」と数えて
// 断り続ける（端末は証明書を受け取れないまま、席だけが埋まる）。#2516 の
// レビュー指摘。だから上限を見る前に、この ID を引いて「席を持つ端末」に
// 数えられるようにする。
//
// q は *pgxpool.Pool（ingestion の edr_ingest は両表に SELECT を持つ、migration 560）。
func EnrollmentTokenAgentFor(ctx context.Context, q interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}, token, pubKeySHA256 string) (string, error) {
	if pubKeySHA256 == "" || !strings.HasPrefix(token, EnrollmentTokenPrefix) {
		return "", nil
	}
	var id string
	err := q.QueryRow(ctx, `
		SELECT u.agent_id::text
		  FROM agent_enrollment_token_uses u
		  JOIN agent_enrollment_tokens t ON t.id = u.token_id
		 WHERE t.token_sha256 = $1 AND u.pubkey_sha256 = $2`,
		hashEnrollmentToken(token), pubKeySHA256).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("登録トークンの使用記録を読めません: %w", err)
	}
	return id, nil
}

// consumeEnrollmentToken records that the holder of the key hashing to
// pubKeySHA256 enrolled as agentID with token, counting one use, and returns
// the agent ID the certificate must be issued for.
//
// A retry by a key that already used the token is not counted again (see
// migration 521), and **gets the agent ID recorded at its first use**, not the
// one proposed now. Ingestion assigns a fresh ID to an enrollment that names
// none, so honouring the proposed ID would let one holder of a used-up
// single-use token mint new endpoints without limit; the retry is the same
// endpoint, so it keeps the same ID (renewal keeps its ID the same way).
//
// The check and the count happen under a row lock, so two enrollments racing
// for the last use resolve to one.
func (s *AgentStore) consumeEnrollmentToken(ctx context.Context, token, pubKeySHA256, agentID string) (string, error) {
	if pubKeySHA256 == "" {
		return "", fmt.Errorf("consumeEnrollmentToken: empty public key hash")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return "", fmt.Errorf("トークン検証失敗: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	r, err := scanEnrollmentToken(tx.QueryRow(ctx, enrollmentTokenSelect+` FOR UPDATE OF t`,
		hashEnrollmentToken(token), pubKeySHA256))
	if err != nil {
		return "", err
	}
	// **使用の記録はロックを取った後の別の文で読み直す。** 上の文の EXISTS は
	// ロックを待つ前の snapshot で評価されるので、同じ鍵の再試行が 1 回目と
	// 同時に走ると、1 回目の記録は見えず use_count だけが新しくなり、
	// 「使い切り」で断られる（端末はトークンを捨てる）。READ COMMITTED では
	// 文ごとに snapshot を取り直すので、ここでは確定した記録が見える。
	var recorded string
	err = tx.QueryRow(ctx, `
		SELECT agent_id FROM agent_enrollment_token_uses
		WHERE token_id = $1::uuid AND pubkey_sha256 = $2`, r.id, pubKeySHA256).Scan(&recorded)
	switch {
	case err == nil:
		r.usedByKey = true
	case errors.Is(err, pgx.ErrNoRows):
		r.usedByKey = false
	default:
		return "", fmt.Errorf("トークン検証失敗: %w", err)
	}
	if err := r.refusal(time.Now()); err != nil {
		return "", err
	}
	if r.usedByKey {
		// 同じ鍵の再試行。1 回目の記録が既にあり、端末も同じ。
		return recorded, nil
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO agent_enrollment_token_uses (token_id, pubkey_sha256, agent_id)
		VALUES ($1::uuid, $2, $3)`, r.id, pubKeySHA256, agentID); err != nil {
		return "", fmt.Errorf("トークンの使用を記録できません: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		UPDATE agent_enrollment_tokens
		SET use_count = use_count + 1, last_used_at = NOW()
		WHERE id = $1::uuid`, r.id); err != nil {
		return "", fmt.Errorf("トークンの使用を記録できません: %w", err)
	}
	if err := insertAudit(ctx, tx, AuditActor{}, "enrollment_token_use", r.id, map[string]interface{}{
		"label":         r.label,
		"agent_id":      agentID,
		"pubkey_sha256": pubKeySHA256,
		"use_count":     r.useCount + 1,
		"max_uses":      r.maxUses,
	}); err != nil {
		return "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", fmt.Errorf("トークンの使用を記録できません: %w", err)
	}
	return agentID, nil
}

// LegacyEnrollmentToken describes the legacy shared token's state for the
// console. The token value itself is not part of it.
type LegacyEnrollmentToken struct {
	Configured bool       `json:"configured"`
	Until      *time.Time `json:"until,omitempty"`
	Accepted   bool       `json:"accepted"`
	UpdatedAt  *time.Time `json:"updated_at,omitempty"`
}

// LegacyEnrollmentTokenState reports whether the legacy shared token is set and
// until when it is accepted.
func (s *AgentStore) LegacyEnrollmentTokenState(ctx context.Context) (LegacyEnrollmentToken, error) {
	var st LegacyEnrollmentToken
	var value string
	var updatedAt *time.Time
	err := s.pool.QueryRow(ctx,
		`SELECT value, updated_at FROM settings WHERE key = 'enrollment_token'`).Scan(&value, &updatedAt)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return st, err
	}
	st.Configured = value != ""
	st.UpdatedAt = updatedAt
	until, err := s.legacyEnrollmentUntil(ctx)
	if errors.Is(err, errLegacyDeadlineUnreadable) {
		// 照合と同じく「停止」と読む。画面には期限なしで止まっていると出る。
		st.Accepted = false
		return st, nil
	}
	if err != nil {
		return st, err
	}
	st.Until = until
	st.Accepted = st.Configured && (until == nil || time.Now().Before(*until))
	return st, nil
}

// errLegacyDeadlineUnreadable: settings.enrollment_token_legacy_until holds
// something that is not an RFC 3339 time. Callers treat it as already past:
// someone meant to set a deadline, and failing closed is the safe reading of a
// typo.
var errLegacyDeadlineUnreadable = errors.New("enrollment_token_legacy_until を日時として読めません")

// legacyEnrollmentUntil reads the deadline. nil means no deadline.
func (s *AgentStore) legacyEnrollmentUntil(ctx context.Context) (*time.Time, error) {
	var v string
	err := s.pool.QueryRow(ctx, `SELECT value FROM settings WHERE key = $1`, legacyEnrollmentUntilKey).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("トークン検証失敗: %w", err)
	}
	v = strings.TrimSpace(v)
	if v == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errLegacyDeadlineUnreadable, err)
	}
	return &t, nil
}

// SetLegacyEnrollmentDeadline sets (until != nil) or clears (nil) the date after
// which the legacy shared token stops being accepted. A time in the past stops
// it immediately. Recorded in audit_logs.
func (s *AgentStore) SetLegacyEnrollmentDeadline(ctx context.Context, actor AuditActor, until *time.Time) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	value := ""
	details := map[string]interface{}{"until": nil}
	if until != nil {
		value = until.UTC().Format(time.RFC3339)
		details["until"] = value
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO settings (key, value, updated_at) VALUES ($1, $2, NOW())
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()`, legacyEnrollmentUntilKey, value); err != nil {
		return err
	}
	if err := insertAudit(ctx, tx, actor, "enrollment_token_legacy_deadline", legacyEnrollmentUntilKey, details); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// RotateLegacyEnrollmentToken replaces the legacy shared token and records who
// did it. Before migration 521 the rotation left no trace but settings.updated_at.
func (s *AgentStore) RotateLegacyEnrollmentToken(ctx context.Context, actor AuditActor, newToken string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `
		INSERT INTO settings (key, value, updated_at) VALUES ('enrollment_token', $1, NOW())
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()`, newToken); err != nil {
		return err
	}
	if err := insertAudit(ctx, tx, actor, "enrollment_token_legacy_rotate", "enrollment_token", map[string]interface{}{}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
