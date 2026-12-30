package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// IncidentEscalation は、インシデントを誰かへ上げた記録 1 件。
// 相手への通知はしない（利用者宛ての通知の仕組みがサーバに無い）。
type IncidentEscalation struct {
	ID              string `json:"id"`
	IncidentID      string `json:"incident_id"`
	EscalatedBy     string `json:"escalated_by,omitempty"`
	EscalatedByName string `json:"escalated_by_name,omitempty"`
	// 上げた先の利用者が削除されると空になる（記録は残す。migration 600 の ON DELETE SET NULL）
	EscalatedTo     string    `json:"escalated_to"`
	EscalatedToName string    `json:"escalated_to_name,omitempty"`
	Urgency         string    `json:"urgency"`
	Reason          string    `json:"reason"`
	CreatedAt       time.Time `json:"created_at"`
}

// IncidentEscalationUrgencies は、受け付ける緊急度（表の CHECK と同じ）。
var IncidentEscalationUrgencies = []string{"low", "medium", "high", "critical"}

// ErrEscalationTargetNotInTenant は、上げる先のユーザーが同じテナントに居ない。
var ErrEscalationTargetNotInTenant = errors.New("エスカレーション先のユーザーが見つかりません")

// IncidentEscalationStore はインシデントのエスカレーションの記録を扱う。
// どのメソッドもテナントを WHERE に入れる。
type IncidentEscalationStore struct {
	pool *pgxpool.Pool
}

// NewIncidentEscalationStore を作る。
func NewIncidentEscalationStore(pool *pgxpool.Pool) *IncidentEscalationStore {
	return &IncidentEscalationStore{pool: pool}
}

// IncidentInTenant は、インシデントが tenantID のものかを答える。
func (s *IncidentEscalationStore) IncidentInTenant(ctx context.Context, incidentID, tenantID string) bool {
	return incidentInTenant(ctx, s.pool, incidentID, tenantID)
}

// List は、インシデントのエスカレーションを新しい順に返す。
func (s *IncidentEscalationStore) List(ctx context.Context, incidentID, tenantID string) ([]IncidentEscalation, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT e.id::text, e.incident_id::text,
		       COALESCE(e.escalated_by::text, ''), COALESCE(NULLIF(b.full_name, ''), b.email, ''),
		       COALESCE(e.escalated_to::text, ''), COALESCE(NULLIF(t.full_name, ''), t.email, ''),
		       e.urgency, e.reason, e.created_at
		FROM incident_escalations e
		LEFT JOIN users b ON b.id = e.escalated_by
		LEFT JOIN users t ON t.id = e.escalated_to
		WHERE e.incident_id = $1::uuid AND e.tenant_id = $2::uuid
		ORDER BY e.created_at DESC, e.id`, incidentID, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IncidentEscalation{}
	for rows.Next() {
		var e IncidentEscalation
		if err := rows.Scan(&e.ID, &e.IncidentID, &e.EscalatedBy, &e.EscalatedByName,
			&e.EscalatedTo, &e.EscalatedToName, &e.Urgency, &e.Reason, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// Add は記録を 1 件残す。上げる先のユーザーのテナントは INSERT … SELECT の中で
// 確かめる（別の問い合わせにすると、確かめた後に移されたユーザーを入れうる）。
// escalatedBy が UUID でなければ（API キーなど）上げた人は空にする。
func (s *IncidentEscalationStore) Add(ctx context.Context, incidentID, tenantID, targetUserID, urgency, reason, escalatedBy string) (*IncidentEscalation, error) {
	if _, err := uuid.Parse(targetUserID); err != nil {
		return nil, ErrEscalationTargetNotInTenant
	}
	var by *string
	if _, err := uuid.Parse(escalatedBy); err == nil {
		by = &escalatedBy
	}
	e := IncidentEscalation{IncidentID: incidentID, Urgency: urgency, Reason: reason}
	err := s.pool.QueryRow(ctx, `
		INSERT INTO incident_escalations (tenant_id, incident_id, escalated_by, escalated_to, urgency, reason)
		SELECT $2::uuid, $1::uuid, $6::uuid, u.id, $4, $5
		FROM users u
		WHERE u.id = $3::uuid AND u.tenant_id = $2::uuid
		RETURNING id::text, COALESCE(escalated_by::text, ''), COALESCE(escalated_to::text, ''), created_at`,
		incidentID, tenantID, targetUserID, urgency, reason, by,
	).Scan(&e.ID, &e.EscalatedBy, &e.EscalatedTo, &e.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrEscalationTargetNotInTenant
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}
