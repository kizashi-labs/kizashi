package geoblock

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrNotFound は対象の行が無いこと。
var ErrNotFound = errors.New("geoblock: 見つかりません")

// ErrDuplicate は同じ国・同じ範囲が既にあること。
var ErrDuplicate = errors.New("geoblock: 既にあります")

// Event は遮断に当たった接続（記録だけを含む）。
type Event struct {
	ID          int64     `json:"id"`
	OccurredAt  time.Time `json:"timestamp"`
	IP          string    `json:"ip"`
	CountryCode string    `json:"country_code"`
	Path        string    `json:"path"`
	UserAgent   string    `json:"user_agent"`
	Enforced    bool      `json:"enforced"`
	Reason      string    `json:"reason"`
}

// hitWindow は国ルールの action_count を数える期間（保持期間と同じ）。
const hitWindow = 30 * 24 * time.Hour

// Store は migration 580 の 4 表を読み書きする。
type Store struct {
	pool *pgxpool.Pool
}

// NewStore を作る。
func NewStore(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

// Snapshot は判定に使う一式を読む。
func (s *Store) Snapshot(ctx context.Context) (Snapshot, error) {
	var snap Snapshot
	cfg, err := s.Config(ctx)
	if err != nil {
		return snap, err
	}
	countries, err := s.Countries(ctx)
	if err != nil {
		return snap, err
	}
	exceptions, err := s.Exceptions(ctx)
	if err != nil {
		return snap, err
	}
	return Snapshot{Config: cfg, Countries: countries, Exceptions: exceptions}, nil
}

// Config を読む。行が無ければ既定（無効）を返す。
func (s *Store) Config(ctx context.Context) (Config, error) {
	c := Config{Mode: ModeBlockListed}
	err := s.pool.QueryRow(ctx, `
		SELECT enabled, enforce, mode, updated_at, updated_by
		  FROM geo_blocking_config WHERE id = 1`).
		Scan(&c.Enabled, &c.Enforce, &c.Mode, &c.UpdatedAt, &c.UpdatedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, nil
	}
	if err != nil {
		return c, fmt.Errorf("geo_blocking_config を読めません: %w", err)
	}
	return c, nil
}

// PutConfig を保存して、保存後の値を返す。
func (s *Store) PutConfig(ctx context.Context, c Config, by string) (Config, error) {
	out := Config{}
	err := s.pool.QueryRow(ctx, `
		INSERT INTO geo_blocking_config (id, enabled, enforce, mode, updated_at, updated_by)
		VALUES (1, $1, $2, $3, NOW(), $4)
		ON CONFLICT (id) DO UPDATE
		   SET enabled = EXCLUDED.enabled, enforce = EXCLUDED.enforce,
		       mode = EXCLUDED.mode, updated_at = NOW(), updated_by = EXCLUDED.updated_by
		RETURNING enabled, enforce, mode, updated_at, updated_by`,
		c.Enabled, c.Enforce, c.Mode, by).
		Scan(&out.Enabled, &out.Enforce, &out.Mode, &out.UpdatedAt, &out.UpdatedBy)
	if err != nil {
		return out, fmt.Errorf("geo_blocking_config を保存できません: %w", err)
	}
	return out, nil
}

// Countries を国コード順に読む。action_count は直近 30 日の遮断の数。
func (s *Store) Countries(ctx context.Context) ([]CountryRule, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT c.id, c.country_code, c.action, c.added_by, c.added_at,
		       COALESCE((SELECT COUNT(*) FROM geo_blocking_events e
		                  WHERE e.country_code = c.country_code
		                    AND e.occurred_at > $1), 0)
		  FROM geo_blocking_countries c
		 ORDER BY c.country_code`, time.Now().Add(-hitWindow))
	if err != nil {
		return nil, fmt.Errorf("geo_blocking_countries を読めません: %w", err)
	}
	defer rows.Close()
	out := []CountryRule{}
	for rows.Next() {
		var r CountryRule
		if err := rows.Scan(&r.ID, &r.CountryCode, &r.Action, &r.AddedBy, &r.AddedAt, &r.ActionCount); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// AddCountry を足す。同じ国があれば ErrDuplicate。
func (s *Store) AddCountry(ctx context.Context, code, action, by string) (CountryRule, error) {
	r := CountryRule{}
	err := s.pool.QueryRow(ctx, `
		INSERT INTO geo_blocking_countries (country_code, action, added_by)
		VALUES ($1, $2, $3)
		RETURNING id, country_code, action, added_by, added_at`, code, action, by).
		Scan(&r.ID, &r.CountryCode, &r.Action, &r.AddedBy, &r.AddedAt)
	if isUniqueViolation(err) {
		return r, ErrDuplicate
	}
	if err != nil {
		return r, fmt.Errorf("国ルールを保存できません: %w", err)
	}
	return r, nil
}

// SetCountryAction は国ルールの動作を変える。
func (s *Store) SetCountryAction(ctx context.Context, id, action string) (CountryRule, error) {
	r := CountryRule{}
	err := s.pool.QueryRow(ctx, `
		UPDATE geo_blocking_countries SET action = $2 WHERE id = $1
		RETURNING id, country_code, action, added_by, added_at`, id, action).
		Scan(&r.ID, &r.CountryCode, &r.Action, &r.AddedBy, &r.AddedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, ErrNotFound
	}
	if err != nil {
		return r, fmt.Errorf("国ルールを保存できません: %w", err)
	}
	return r, nil
}

// DeleteCountry を消す。
func (s *Store) DeleteCountry(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM geo_blocking_countries WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("国ルールを消せません: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// Exceptions を足した順に読む（期限切れも含む。画面で期限切れと出すため）。
func (s *Store) Exceptions(ctx context.Context) ([]Exception, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, cidr::TEXT, description, bypass_type, added_by, added_at, expires_at
		  FROM geo_blocking_exceptions
		 ORDER BY added_at, id`)
	if err != nil {
		return nil, fmt.Errorf("geo_blocking_exceptions を読めません: %w", err)
	}
	defer rows.Close()
	out := []Exception{}
	for rows.Next() {
		var e Exception
		if err := rows.Scan(&e.ID, &e.CIDR, &e.Description, &e.BypassType, &e.AddedBy, &e.AddedAt, &e.ExpiresAt); err != nil {
			return nil, err
		}
		// 判定（Decide）は読めない範囲を「どこにも当たらない」として扱うので、
		// ここで黙って通すと always_block の例外が効いていないことに誰も気づかない。
		// cidr 型なので起きないはずだが、起きたら設定ごと読めないと言う
		// （Guard は直前に読めた設定で判定を続ける）。
		if _, perr := netip.ParsePrefix(e.CIDR); perr != nil {
			return nil, fmt.Errorf("例外 %s の範囲 %q を読めません: %w", e.ID, e.CIDR, perr)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// AddException を足す。同じ範囲があれば ErrDuplicate。
func (s *Store) AddException(ctx context.Context, e Exception, by string) (Exception, error) {
	out := Exception{}
	err := s.pool.QueryRow(ctx, `
		INSERT INTO geo_blocking_exceptions (cidr, description, bypass_type, added_by, expires_at)
		VALUES ($1::CIDR, $2, $3, $4, $5)
		RETURNING id, cidr::TEXT, description, bypass_type, added_by, added_at, expires_at`,
		e.CIDR, e.Description, e.BypassType, by, e.ExpiresAt).
		Scan(&out.ID, &out.CIDR, &out.Description, &out.BypassType, &out.AddedBy, &out.AddedAt, &out.ExpiresAt)
	if isUniqueViolation(err) {
		return out, ErrDuplicate
	}
	if err != nil {
		return out, fmt.Errorf("例外を保存できません: %w", err)
	}
	return out, nil
}

// DeleteException を消す。
func (s *Store) DeleteException(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM geo_blocking_exceptions WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("例外を消せません: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// InsertEvent を 1 件書く。
func (s *Store) InsertEvent(ctx context.Context, e Event) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO geo_blocking_events (occurred_at, ip, country_code, path, user_agent, enforced, reason)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		e.OccurredAt, e.IP, e.CountryCode, e.Path, e.UserAgent, e.Enforced, e.Reason)
	return err
}

// Events を新しい順に limit 件読む。
func (s *Store) Events(ctx context.Context, limit int) ([]Event, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, occurred_at, ip, country_code, path, user_agent, enforced, reason
		  FROM geo_blocking_events
		 ORDER BY occurred_at DESC, id DESC
		 LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("geo_blocking_events を読めません: %w", err)
	}
	defer rows.Close()
	out := []Event{}
	for rows.Next() {
		var e Event
		if err := rows.Scan(&e.ID, &e.OccurredAt, &e.IP, &e.CountryCode, &e.Path, &e.UserAgent, &e.Enforced, &e.Reason); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// PruneEvents は保持期間より古い記録を消す。
func (s *Store) PruneEvents(ctx context.Context, now time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx,
		`DELETE FROM geo_blocking_events WHERE occurred_at < $1`, now.Add(-hitWindow))
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
