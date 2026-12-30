package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PostMortemActionItem は、事後検証のアクションアイテム 1 行（画面のフォームの行そのまま）。
type PostMortemActionItem struct {
	ID   string `json:"id"`
	Text string `json:"text"`
	Done bool   `json:"done"`
}

// IncidentPostMortem は、インシデント 1 件の事後検証。
type IncidentPostMortem struct {
	ID              string                 `json:"id"`
	IncidentID      string                 `json:"incident_id"`
	RootCause       string                 `json:"root_cause"`
	AffectedSystems string                 `json:"affected_systems"`
	AffectedUsers   string                 `json:"affected_users"`
	DurationMinutes int                    `json:"duration_minutes"`
	LessonsLearned  string                 `json:"lessons_learned"`
	ActionItems     []PostMortemActionItem `json:"action_items"`
	UpdatedBy       string                 `json:"updated_by,omitempty"`
	CreatedAt       time.Time              `json:"created_at"`
	UpdatedAt       time.Time              `json:"updated_at"`
}

// IncidentPostMortemStore はインシデントの事後検証を扱う。
// どのメソッドもテナントを WHERE に入れる。
type IncidentPostMortemStore struct {
	pool *pgxpool.Pool
}

// NewIncidentPostMortemStore を作る。
func NewIncidentPostMortemStore(pool *pgxpool.Pool) *IncidentPostMortemStore {
	return &IncidentPostMortemStore{pool: pool}
}

// IncidentInTenant は、インシデントが tenantID のものかを答える。
func (s *IncidentPostMortemStore) IncidentInTenant(ctx context.Context, incidentID, tenantID string) bool {
	return incidentInTenant(ctx, s.pool, incidentID, tenantID)
}

const postMortemCols = `id::text, incident_id::text, root_cause, affected_systems, affected_users,
	duration_minutes, lessons_learned, action_items, COALESCE(updated_by::text, ''), created_at, updated_at`

func scanPostMortem(row pgx.Row) (*IncidentPostMortem, error) {
	var pm IncidentPostMortem
	var items []byte
	if err := row.Scan(&pm.ID, &pm.IncidentID, &pm.RootCause, &pm.AffectedSystems, &pm.AffectedUsers,
		&pm.DurationMinutes, &pm.LessonsLearned, &items, &pm.UpdatedBy, &pm.CreatedAt, &pm.UpdatedAt); err != nil {
		return nil, err
	}
	pm.ActionItems = []PostMortemActionItem{}
	if err := json.Unmarshal(items, &pm.ActionItems); err != nil {
		return nil, err
	}
	return &pm, nil
}

// Get は事後検証を返す。まだ書かれていなければ (nil, nil)。
func (s *IncidentPostMortemStore) Get(ctx context.Context, incidentID, tenantID string) (*IncidentPostMortem, error) {
	pm, err := scanPostMortem(s.pool.QueryRow(ctx,
		`SELECT `+postMortemCols+` FROM incident_post_mortems
		 WHERE incident_id = $1::uuid AND tenant_id = $2::uuid`, incidentID, tenantID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return pm, err
}

// Save は事後検証を書く（無ければ作り、あれば丸ごと置き換える）。
// updatedBy が UUID でなければ（API キーなど）更新者は空にする。
func (s *IncidentPostMortemStore) Save(ctx context.Context, incidentID, tenantID string, pm IncidentPostMortem, updatedBy string) (*IncidentPostMortem, error) {
	if pm.ActionItems == nil {
		pm.ActionItems = []PostMortemActionItem{}
	}
	items, err := json.Marshal(pm.ActionItems)
	if err != nil {
		return nil, err
	}
	var by *string
	if _, err := uuid.Parse(updatedBy); err == nil {
		by = &updatedBy
	}
	// ON CONFLICT の UPDATE にもテナントを入れる。incident_id は表全体で一意なので、
	// 呼び出し側が親を確かめ損ねても、他テナントの行は書き換わらない（0 行で返る）。
	return scanPostMortem(s.pool.QueryRow(ctx, `
		INSERT INTO incident_post_mortems
		       (tenant_id, incident_id, root_cause, affected_systems, affected_users,
		        duration_minutes, lessons_learned, action_items, updated_by)
		VALUES ($2::uuid, $1::uuid, $3, $4, $5, $6, $7, $8::jsonb, $9::uuid)
		ON CONFLICT (incident_id) DO UPDATE SET
		       root_cause = EXCLUDED.root_cause,
		       affected_systems = EXCLUDED.affected_systems,
		       affected_users = EXCLUDED.affected_users,
		       duration_minutes = EXCLUDED.duration_minutes,
		       lessons_learned = EXCLUDED.lessons_learned,
		       action_items = EXCLUDED.action_items,
		       updated_by = EXCLUDED.updated_by,
		       updated_at = NOW()
		 WHERE incident_post_mortems.tenant_id = EXCLUDED.tenant_id
		RETURNING `+postMortemCols,
		incidentID, tenantID, pm.RootCause, pm.AffectedSystems, pm.AffectedUsers,
		pm.DurationMinutes, pm.LessonsLearned, string(items), by))
}
