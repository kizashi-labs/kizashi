package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// ReportSchedule defines a recurring report generation task.
type ReportSchedule struct {
	ID            string     `json:"id"`
	TenantID      string     `json:"-"` // 予定を作ったテナント。配信の集計もこのテナントで作る
	Name          string     `json:"name"`
	ReportType    string     `json:"report_type"`
	Frequency     string     `json:"frequency"` // daily | weekly | monthly
	DayOfWeek     *int       `json:"day_of_week,omitempty"`
	DayOfMonth    *int       `json:"day_of_month,omitempty"`
	Hour          int        `json:"hour"`
	Recipients    []string   `json:"recipients"`
	IsActive      bool       `json:"is_active"`
	LastRunAt     *time.Time `json:"last_run_at,omitempty"`
	NextRunAt     time.Time  `json:"next_run_at"`
	CreatedBy     *string    `json:"created_by,omitempty"`
	CreatedByName string     `json:"created_by_name,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

// ReportScheduleStore manages scheduled report persistence.
type ReportScheduleStore struct {
	pool *pgxpool.Pool
}

func NewReportScheduleStore(db *DB) *ReportScheduleStore {
	return &ReportScheduleStore{pool: db.Pool()}
}

func scanSchedule(sc *ReportSchedule, rows interface {
	Scan(...interface{}) error
}) error {
	var createdBy *string
	var recipients []string
	err := rows.Scan(
		&sc.ID, &sc.Name, &sc.ReportType, &sc.Frequency,
		&sc.DayOfWeek, &sc.DayOfMonth, &sc.Hour,
		&recipients, &sc.IsActive,
		&sc.LastRunAt, &sc.NextRunAt,
		&createdBy, &sc.CreatedByName,
		&sc.CreatedAt, &sc.UpdatedAt,
		&sc.TenantID,
	)
	if err != nil {
		return err
	}
	sc.Recipients = recipients
	if sc.Recipients == nil {
		sc.Recipients = []string{}
	}
	sc.CreatedBy = createdBy
	return nil
}

const scheduleSelectSQL = `
	SELECT rs.id, rs.name, rs.report_type, rs.frequency,
	       rs.day_of_week, rs.day_of_month, rs.hour,
	       rs.recipients, rs.is_active,
	       rs.last_run_at, rs.next_run_at,
	       rs.created_by::text,
	       COALESCE(NULLIF(u.full_name,''), u.email, ''),
	       rs.created_at, rs.updated_at,
	       COALESCE(rs.tenant_id::text, '')
	FROM report_schedules rs
	LEFT JOIN users u ON u.id = rs.created_by`

// ErrReportScheduleNotFound は、その ID の予定がこのテナントに無いことを表します
// （別テナントの予定も同じ扱い。あるかどうかを漏らさない）。
var ErrReportScheduleNotFound = fmt.Errorf("report schedule not found")

// List returns the tenant's schedules newest-first.
// **テナントは必須です。** 空では何も返しません（全社の予定に届かせない）。
func (s *ReportScheduleStore) List(ctx context.Context, tenantID string) ([]*ReportSchedule, error) {
	if tenantID == "" {
		return []*ReportSchedule{}, nil
	}
	rows, err := s.pool.Query(ctx, scheduleSelectSQL+`
		WHERE rs.tenant_id = $1::uuid
		ORDER BY rs.created_at DESC`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var schedules []*ReportSchedule
	for rows.Next() {
		sc := &ReportSchedule{}
		if err := scanSchedule(sc, rows); err != nil {
			continue
		}
		schedules = append(schedules, sc)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if schedules == nil {
		schedules = []*ReportSchedule{}
	}
	return schedules, nil
}

// Insert creates a new schedule, returns the new ID. sc.TenantID は必須です。
func (s *ReportScheduleStore) Insert(ctx context.Context, sc *ReportSchedule) (string, error) {
	if sc.TenantID == "" {
		return "", fmt.Errorf("report schedule: tenant is required")
	}
	if sc.Recipients == nil {
		sc.Recipients = []string{}
	}
	var id string
	err := s.pool.QueryRow(ctx, `
		INSERT INTO report_schedules
		  (name, report_type, frequency, day_of_week, day_of_month, hour,
		   recipients, is_active, next_run_at, created_by, tenant_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::uuid, $11::uuid)
		RETURNING id`,
		sc.Name, sc.ReportType, sc.Frequency,
		sc.DayOfWeek, sc.DayOfMonth, sc.Hour,
		sc.Recipients, sc.IsActive, sc.NextRunAt,
		nilIfEmpty(sc.CreatedBy), sc.TenantID,
	).Scan(&id)
	return id, err
}

// Update replaces a schedule's editable fields. sc.TenantID の予定だけに届きます
// （別テナントの予定は ErrReportScheduleNotFound）。
func (s *ReportScheduleStore) Update(ctx context.Context, sc *ReportSchedule) error {
	if sc.Recipients == nil {
		sc.Recipients = []string{}
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE report_schedules
		SET name=$2, report_type=$3, frequency=$4,
		    day_of_week=$5, day_of_month=$6, hour=$7,
		    recipients=$8, is_active=$9, next_run_at=$10, updated_at=NOW()
		WHERE id::text=$1 AND tenant_id = NULLIF($11, '')::uuid`,
		sc.ID, sc.Name, sc.ReportType, sc.Frequency,
		sc.DayOfWeek, sc.DayOfMonth, sc.Hour,
		sc.Recipients, sc.IsActive, sc.NextRunAt, sc.TenantID,
	)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrReportScheduleNotFound
	}
	return nil
}

// Delete removes one of the tenant's schedules.
func (s *ReportScheduleStore) Delete(ctx context.Context, tenantID, id string) error {
	result, err := s.pool.Exec(ctx,
		"DELETE FROM report_schedules WHERE id::text = $1 AND tenant_id = NULLIF($2, '')::uuid", id, tenantID)
	if err != nil {
		return err
	}
	if result.RowsAffected() == 0 {
		return ErrReportScheduleNotFound
	}
	return nil
}

// SetActive toggles the is_active flag of one of the tenant's schedules.
func (s *ReportScheduleStore) SetActive(ctx context.Context, tenantID, id string, active bool) error {
	tag, err := s.pool.Exec(ctx,
		"UPDATE report_schedules SET is_active=$2, updated_at=NOW() WHERE id::text=$1 AND tenant_id = NULLIF($3, '')::uuid",
		id, active, tenantID,
	)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrReportScheduleNotFound
	}
	return nil
}

// GetDue returns active schedules whose next_run_at has passed.
func (s *ReportScheduleStore) GetDue(ctx context.Context) ([]*ReportSchedule, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT rs.id, rs.name, rs.report_type, rs.frequency,
		       rs.day_of_week, rs.day_of_month, rs.hour,
		       rs.recipients, rs.is_active,
		       rs.last_run_at, rs.next_run_at,
		       rs.created_by::text,
		       '',
		       rs.created_at, rs.updated_at,
		       COALESCE(rs.tenant_id::text, '')
		FROM report_schedules rs
		WHERE rs.is_active = TRUE AND rs.next_run_at <= NOW()`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var schedules []*ReportSchedule
	for rows.Next() {
		sc := &ReportSchedule{}
		if err := scanSchedule(sc, rows); err != nil {
			continue
		}
		schedules = append(schedules, sc)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return schedules, nil
}

// MarkRun は次回の実行を進める。last_run_at を進めるのは、実際に送れたときだけ。
func (s *ReportScheduleStore) MarkRun(ctx context.Context, id string, nextRun time.Time, delivered bool) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE report_schedules
		SET last_run_at=CASE WHEN $3 THEN NOW() ELSE last_run_at END, next_run_at=$2, updated_at=NOW()
		WHERE id=$1`,
		id, nextRun, delivered,
	)
	return err
}

// ComputeNextRun calculates the next scheduled run time after the given instant.
func ComputeNextRun(sc *ReportSchedule, after time.Time) time.Time {
	base := time.Date(after.Year(), after.Month(), after.Day(), sc.Hour, 0, 0, 0, time.UTC)

	switch sc.Frequency {
	case "daily":
		next := base
		if !next.After(after) {
			next = next.Add(24 * time.Hour)
		}
		return next
	case "weekly":
		dow := 0
		if sc.DayOfWeek != nil && *sc.DayOfWeek >= 0 && *sc.DayOfWeek <= 6 {
			dow = *sc.DayOfWeek // 範囲外は日曜（一致する曜日が無いと下の繰り返しが終わらない）
		}
		next := base
		for int(next.Weekday()) != dow || !next.After(after) {
			next = next.Add(24 * time.Hour)
		}
		return next
	case "monthly":
		dom := 1
		if sc.DayOfMonth != nil {
			dom = *sc.DayOfMonth
		}
		next := time.Date(after.Year(), after.Month(), dom, sc.Hour, 0, 0, 0, time.UTC)
		if !next.After(after) {
			next = time.Date(after.Year(), after.Month()+1, dom, sc.Hour, 0, 0, 0, time.UTC)
		}
		return next
	default:
		return after.Add(24 * time.Hour)
	}
}
