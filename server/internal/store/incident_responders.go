package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// IncidentResponder は、インシデントに役割付きで割り当てたユーザー 1 人。
type IncidentResponder struct {
	ID         string    `json:"id"`
	IncidentID string    `json:"incident_id"`
	UserID     string    `json:"user_id"`
	UserName   string    `json:"user_name,omitempty"`
	UserEmail  string    `json:"user_email,omitempty"`
	Role       string    `json:"role"`
	AddedBy    string    `json:"added_by,omitempty"`
	AddedAt    time.Time `json:"added_at"`
}

// IncidentResponderRoles は、受け付ける役割（表の CHECK と同じ）。
var IncidentResponderRoles = []string{"Lead", "Analyst", "Observer"}

var (
	// ErrResponderUserNotInTenant は、割り当てようとしたユーザーが同じテナントに居ない。
	ErrResponderUserNotInTenant = errors.New("ユーザーが見つかりません")
	// ErrResponderExists は、そのユーザーが既にこのインシデントのレスポンダーである。
	ErrResponderExists = errors.New("このユーザーは既にレスポンダーです")
)

// IncidentResponderStore はインシデントのレスポンダーを扱う。
//
// どのメソッドもテナントを WHERE に入れる。呼び出し側は先に
// IncidentInTenant で親を確かめるが、表の側でも他テナントの行には触らない。
type IncidentResponderStore struct {
	pool *pgxpool.Pool
}

// NewIncidentResponderStore を作る。
func NewIncidentResponderStore(pool *pgxpool.Pool) *IncidentResponderStore {
	return &IncidentResponderStore{pool: pool}
}

// IncidentInTenant は、インシデントが tenantID のものかを答える。
func (s *IncidentResponderStore) IncidentInTenant(ctx context.Context, incidentID, tenantID string) bool {
	return incidentInTenant(ctx, s.pool, incidentID, tenantID)
}

// List は、インシデントのレスポンダーを割り当てた順に返す。
func (s *IncidentResponderStore) List(ctx context.Context, incidentID, tenantID string) ([]IncidentResponder, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT r.id::text, r.incident_id::text, r.user_id::text,
		       COALESCE(u.full_name, ''), COALESCE(u.email, ''),
		       r.role, COALESCE(r.added_by, ''), r.added_at
		FROM incident_responders r
		LEFT JOIN users u ON u.id = r.user_id
		WHERE r.incident_id = $1::uuid AND r.tenant_id = $2::uuid
		ORDER BY r.added_at, r.id`, incidentID, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IncidentResponder{}
	for rows.Next() {
		var r IncidentResponder
		if err := rows.Scan(&r.ID, &r.IncidentID, &r.UserID, &r.UserName, &r.UserEmail,
			&r.Role, &r.AddedBy, &r.AddedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Add は、同じテナントのユーザーをレスポンダーに加える。
//
// ユーザーのテナントは INSERT … SELECT の中で確かめる（別の問い合わせにすると、
// 確かめた後に移されたユーザーを入れうる）。行が入らなければ
// ErrResponderUserNotInTenant、同じ人の二重登録は ErrResponderExists。
func (s *IncidentResponderStore) Add(ctx context.Context, incidentID, tenantID, userID, role, addedBy string) (*IncidentResponder, error) {
	if _, err := uuid.Parse(userID); err != nil {
		return nil, ErrResponderUserNotInTenant
	}
	var r IncidentResponder
	err := s.pool.QueryRow(ctx, `
		INSERT INTO incident_responders (tenant_id, incident_id, user_id, role, added_by)
		SELECT $2::uuid, $1::uuid, u.id, $4, NULLIF($5, '')
		FROM users u
		WHERE u.id = $3::uuid AND u.tenant_id = $2::uuid
		RETURNING id::text, incident_id::text, user_id::text, role, COALESCE(added_by, ''), added_at`,
		incidentID, tenantID, userID, role, addedBy,
	).Scan(&r.ID, &r.IncidentID, &r.UserID, &r.Role, &r.AddedBy, &r.AddedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrResponderUserNotInTenant
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return nil, ErrResponderExists
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// Remove は、レスポンダーを外す。消えたら true。
func (s *IncidentResponderStore) Remove(ctx context.Context, incidentID, tenantID, responderID string) (bool, error) {
	// id は文字列で比べる。UUID でない値は 1 行にも当たらず「消えなかった」になる
	// （::uuid に読ませると 22P02 で落ちる。以前は手前で弾いて false, nil を返していた）
	tag, err := s.pool.Exec(ctx, `
		DELETE FROM incident_responders
		WHERE id::text = $1 AND incident_id = $2::uuid AND tenant_id = $3::uuid`,
		responderID, incidentID, tenantID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}
