package store

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// IncidentComm は、インシデントについて外部とやり取りした記録 1 件。
// 送信はしない。誰に・どの手段で・何を伝えたかを残すだけ。
type IncidentComm struct {
	ID           string    `json:"id"`
	IncidentID   string    `json:"incident_id"`
	Type         string    `json:"type"`
	Recipient    string    `json:"recipient"`
	Summary      string    `json:"summary"`
	LoggedBy     string    `json:"logged_by,omitempty"`
	LoggedByName string    `json:"logged_by_name,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

// IncidentCommTypes は、受け付ける種別（表の CHECK と同じ）。
var IncidentCommTypes = []string{"Email", "Slack", "Call", "Other"}

// IncidentCommStore はインシデントのコミュニケーションの記録を扱う。
// どのメソッドもテナントを WHERE に入れる。
type IncidentCommStore struct {
	pool *pgxpool.Pool
}

// NewIncidentCommStore を作る。
func NewIncidentCommStore(pool *pgxpool.Pool) *IncidentCommStore {
	return &IncidentCommStore{pool: pool}
}

// IncidentInTenant は、インシデントが tenantID のものかを答える。
func (s *IncidentCommStore) IncidentInTenant(ctx context.Context, incidentID, tenantID string) bool {
	return incidentInTenant(ctx, s.pool, incidentID, tenantID)
}

// List は、インシデントの記録を新しい順に返す。
func (s *IncidentCommStore) List(ctx context.Context, incidentID, tenantID string) ([]IncidentComm, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT m.id::text, m.incident_id::text, m.type, m.recipient, m.summary,
		       COALESCE(m.logged_by::text, ''), COALESCE(NULLIF(u.full_name, ''), u.email, ''), m.created_at
		FROM incident_comms m
		LEFT JOIN users u ON u.id = m.logged_by
		WHERE m.incident_id = $1::uuid AND m.tenant_id = $2::uuid
		ORDER BY m.created_at DESC, m.id`, incidentID, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IncidentComm{}
	for rows.Next() {
		var m IncidentComm
		if err := rows.Scan(&m.ID, &m.IncidentID, &m.Type, &m.Recipient, &m.Summary,
			&m.LoggedBy, &m.LoggedByName, &m.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// Add は記録を 1 件残す。loggedBy が UUID でなければ（API キーなど）記録者は空にする。
func (s *IncidentCommStore) Add(ctx context.Context, incidentID, tenantID, typ, recipient, summary, loggedBy string) (*IncidentComm, error) {
	var by *string
	if _, err := uuid.Parse(loggedBy); err == nil {
		by = &loggedBy
	}
	m := IncidentComm{IncidentID: incidentID, Type: typ, Recipient: recipient, Summary: summary}
	err := s.pool.QueryRow(ctx, `
		INSERT INTO incident_comms (tenant_id, incident_id, type, recipient, summary, logged_by)
		VALUES ($2::uuid, $1::uuid, $3, $4, $5, $6::uuid)
		RETURNING id::text, COALESCE(logged_by::text, ''), created_at`,
		incidentID, tenantID, typ, recipient, summary, by,
	).Scan(&m.ID, &m.LoggedBy, &m.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &m, nil
}
