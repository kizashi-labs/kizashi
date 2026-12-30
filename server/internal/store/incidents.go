package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/alertstatus"
	"github.com/edr-platform/server/internal/metrics"
)

// Incident groups related alerts into a tracked security incident.
type Incident struct {
	ID             string     `json:"id"`
	Title          string     `json:"title"`
	Description    string     `json:"description,omitempty"`
	Severity       int        `json:"severity"`
	Status         string     `json:"status"`
	AssignedTo     *string    `json:"assigned_to,omitempty"`
	AssignedToName string     `json:"assigned_to_name,omitempty"`
	CreatedBy      *string    `json:"created_by,omitempty"`
	CreatedByName  string     `json:"created_by_name,omitempty"`
	AlertCount     int        `json:"alert_count"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
	ResolvedAt     *time.Time `json:"resolved_at,omitempty"`
}

// IncidentAlert is an alert linked to an incident.
type IncidentAlert struct {
	AlertID        string    `json:"alert_id"`
	Title          string    `json:"title"`
	Severity       int       `json:"severity"`
	Status         string    `json:"status"`
	Hostname       string    `json:"hostname"`
	MITRETechnique string    `json:"mitre_technique"`
	CreatedAt      time.Time `json:"created_at"`
	LinkedAt       time.Time `json:"linked_at"`
}

// IncidentStore manages incident persistence.
type IncidentStore struct {
	pool *pgxpool.Pool
}

func NewIncidentStore(db *DB) *IncidentStore {
	return &IncidentStore{pool: db.Pool()}
}

// Pool returns the underlying connection pool.
func (s *IncidentStore) Pool() *pgxpool.Pool {
	return s.pool
}

// List returns incidents with alert counts, newest first.
// incidentListWhere builds the WHERE clause and arguments for List.
//
// **切り出してあるのは、検査が本物を呼べるようにするためです。**
// 公開はしません —— `List` からしか使わないので、公開すると
// `TestStoreSymbolsAreReachable` の数が1つ増えます。
// 検査ファイルには `buildIncidentWhere` という写しが置いてありましたが、
// **`"active"` の分岐がありません** —— 一覧の既定の絞り込みが、写しには
// 存在しないまま「確かめた」ことになっていました。
//
// 絞り込みが効かないことは、画面では「該当なし」または「全部出た」と
// 同じ姿になります。**どちらも、絞り込みが壊れていることの合図には
// 見えません。**
func incidentListWhere(status, search string) (string, []interface{}) {
	where := "WHERE 1=1"
	args := []interface{}{}
	if status == "active" {
		// "active" = 対応が必要なステータス（解決済み・クローズ済みを除く）
		where += " AND i.status NOT IN (" + alertstatus.IncidentClosedSQL + ")"
	} else if status != "" {
		where += fmt.Sprintf(" AND i.status = $%d", len(args)+1)
		args = append(args, status)
	}
	if search != "" {
		// 検索パレットが `?search=` を送っていたが、以前は読まず、どの語でも
		// 新しい順の先頭を返していた（見直し B2）。
		where += fmt.Sprintf(" AND (i.title ILIKE $%d OR i.description ILIKE $%d)", len(args)+1, len(args)+1)
		args = append(args, "%"+search+"%")
	}
	return where, args
}

// List returns incidents, newest first.
func (s *IncidentStore) List(ctx context.Context, status string, limit, offset int) ([]*Incident, int, error) {
	return s.ListMatching(ctx, status, "", limit, offset)
}

// ListMatching は List に、題名・説明の部分一致（search、空なら絞らない）を足したもの。
func (s *IncidentStore) ListMatching(ctx context.Context, status, search string, limit, offset int) ([]*Incident, int, error) {
	where, args := incidentListWhere(status, search)
	argIdx := len(args) + 1

	var total int
	countArgs := make([]interface{}, len(args))
	copy(countArgs, args)
	if err := s.pool.QueryRow(ctx,
		"SELECT COUNT(*) FROM incidents i "+where, countArgs...,
	).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("数えられませんでした: %w", err)
	}

	args = append(args, limit, offset)
	rows, err := s.pool.Query(ctx, `
		SELECT i.id, i.title, COALESCE(i.description,''),
		       i.severity, i.status,
		       i.assigned_to::text,
		       COALESCE(NULLIF(ua.full_name,''), ua.email, ''),
		       i.created_by::text,
		       COALESCE(NULLIF(uc.full_name,''), uc.email, ''),
		       COUNT(ia.alert_id) AS alert_count,
		       i.created_at, i.updated_at, i.resolved_at
		FROM incidents i
		LEFT JOIN users ua ON ua.id = i.assigned_to
		LEFT JOIN users uc ON uc.id = i.created_by
		LEFT JOIN incident_alerts ia ON ia.incident_id = i.id
		`+where+fmt.Sprintf(`
		GROUP BY i.id, ua.full_name, ua.email, uc.full_name, uc.email
		ORDER BY i.created_at DESC, i.id
		LIMIT $%d OFFSET $%d`, argIdx, argIdx+1),
		args...,
	)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var incidents []*Incident
	for rows.Next() {
		inc := &Incident{}
		var assignedTo, createdBy *string
		if err := rows.Scan(
			&inc.ID, &inc.Title, &inc.Description,
			&inc.Severity, &inc.Status,
			&assignedTo, &inc.AssignedToName,
			&createdBy, &inc.CreatedByName,
			&inc.AlertCount,
			&inc.CreatedAt, &inc.UpdatedAt, &inc.ResolvedAt,
		); err != nil {
			continue
		}
		inc.AssignedTo = assignedTo
		inc.CreatedBy = createdBy
		incidents = append(incidents, inc)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	if incidents == nil {
		incidents = []*Incident{}
	}
	return incidents, total, nil
}

// Get retrieves a single incident.
func (s *IncidentStore) Get(ctx context.Context, id string) (*Incident, error) {
	inc := &Incident{}
	var assignedTo, createdBy *string
	err := s.pool.QueryRow(ctx, `
		SELECT i.id, i.title, COALESCE(i.description,''),
		       i.severity, i.status,
		       i.assigned_to::text,
		       COALESCE(NULLIF(ua.full_name,''), ua.email, ''),
		       i.created_by::text,
		       COALESCE(NULLIF(uc.full_name,''), uc.email, ''),
		       COUNT(ia.alert_id),
		       i.created_at, i.updated_at, i.resolved_at
		FROM incidents i
		LEFT JOIN users ua ON ua.id = i.assigned_to
		LEFT JOIN users uc ON uc.id = i.created_by
		LEFT JOIN incident_alerts ia ON ia.incident_id = i.id
		WHERE i.id = $1
		GROUP BY i.id, ua.full_name, ua.email, uc.full_name, uc.email`, id,
	).Scan(
		&inc.ID, &inc.Title, &inc.Description,
		&inc.Severity, &inc.Status,
		&assignedTo, &inc.AssignedToName,
		&createdBy, &inc.CreatedByName,
		&inc.AlertCount,
		&inc.CreatedAt, &inc.UpdatedAt, &inc.ResolvedAt,
	)
	if err != nil {
		return nil, err
	}
	inc.AssignedTo = assignedTo
	inc.CreatedBy = createdBy
	return inc, nil
}

// Insert creates a new incident in the ctx's tenant (the column DEFAULT).
func (s *IncidentStore) Insert(ctx context.Context, inc *Incident) (string, error) {
	return s.InsertInTenant(ctx, inc, "")
}

// InsertInTenant creates a new incident in the given tenant ("" = the column
// DEFAULT, i.e. what Insert does).
//
// テナントを名乗らない書き手（detection の相関）が、束ねた端末のテナントに作る
// ための口（段階 0。alert_tenant.go）。Insert のままだと列の DEFAULT が 'system' を
// 既定テナントに読み替え、端末のテナントに入ったアラートが既定テナントの
// インシデントに紐付く。
func (s *IncidentStore) InsertInTenant(ctx context.Context, inc *Incident, tenantID string) (string, error) {
	var id string
	// 閉じた状態で作るなら、その時点を resolved_at に入れる（`incidentResolvedAtOnCreateSQL`）。
	err := s.pool.QueryRow(ctx, `
		INSERT INTO incidents (title, description, severity, status, created_by, tenant_id, resolved_at)
		VALUES ($1, $2, $3, $4, $5::uuid, `+ExplicitTenantSQL("$6::text")+`, `+incidentResolvedAtOnCreateSQL+`)
		RETURNING id`,
		inc.Title, inc.Description, inc.Severity, inc.Status,
		nilIfEmpty(inc.CreatedBy), tenantID,
	).Scan(&id)
	if err == nil {
		// edr_incidents_total。失敗したときに数えると、
		// 「作られた数」ではなく「試した数」になる。
		metrics.IncidentsCreated.WithLabelValues(metrics.SeverityLabel(inc.Severity)).Inc()
	}
	return id, err
}

// incidentResolvedAtOnCreateSQL は、INSERT で status（$4）が閉じた側なら
// 作った時点を resolved_at に入れる式。
//
// **`POST /incidents` は status を受け取り、閉じた状態でも作れる。** 以前は
// resolved_at の列を持たず、そうして作ったインシデントは「閉じているのに
// いつ終わったかが空」になり、MTTR の集計（`resolved_at IS NOT NULL`）から
// 黙って落ちていた。
const incidentResolvedAtOnCreateSQL = `CASE WHEN $4::text IN (` + alertstatus.IncidentClosedSQL + `) THEN NOW() END`

// Update updates incident fields.
//
// resolved_at は status（$4）で決める:
//
//	閉じた側へ（または閉じたまま）   最初に閉じた時刻を保つ。まだ無ければ今
//	開いた側へ（開き直し）           消す
//
// ★**以前は閉じた側なら毎回 `NOW()` で上書きしていた。** この関数は担当者の
// 付け替え（`IncidentHandler.Assign`）からも今の status のまま呼ばれるので、
// 閉じたインシデントの担当を替えるだけで「解決した時刻」が今に動いた。
// 逆に開き直しでは前の resolved_at が残り、開いているのに解決時刻を持つ
// インシデントが MTTR に数えられていた。
func (s *IncidentStore) Update(ctx context.Context, id, title, description, status string, severity int, assignedTo *string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE incidents
		SET title=$2, description=$3, status=$4, severity=$5,
		    assigned_to=$6::uuid, updated_at=NOW(),
		    resolved_at = CASE WHEN $4::text IN (`+alertstatus.IncidentClosedSQL+`)
		                       THEN COALESCE(resolved_at, NOW())
		                       ELSE NULL END
		WHERE id=$1`,
		id, title, description, status, severity,
		nilIfEmpty(assignedTo),
	)
	return err
}

// Delete removes an incident of tenantID and its alert links.
//
// **紐付けを外すのと消すのは 1 つの変更で、どちらもテナントで絞ります。**
// correlation_groups はテナント列も RLS も持たず、以前は
// `WHERE incident_id = $1` だけで外していました。他テナントの UUID を
// 渡すと、incidents の DELETE は RLS で 0 行（404）なのに、相手の
// 相関グループの紐付けだけが外れて残りました。
func (s *IncidentStore) Delete(ctx context.Context, id, tenantID string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Nullify references in tables without ON DELETE CASCADE before deleting.
	//
	// **捨てられませんでした。** `correlation_groups.incident_id` には
	// `REFERENCES incidents(id)`（CASCADE 無し、migration 036）が付いて
	// いるので、ここが書けなければ**次の DELETE が外部キー違反で落ちます**
	// —— 利用者に届くのは 23503 の生のメッセージで、「相関グループの
	// 紐付けを外せなかった」ことは分かりません。先に答えます。
	//
	// グループ自身はテナントを持たないので、親（incidents）のテナントで絞る。
	if _, err := tx.Exec(ctx, `
		UPDATE correlation_groups SET incident_id = NULL
		 WHERE incident_id = (SELECT id FROM incidents WHERE id = $1::uuid AND tenant_id = $2::uuid)`,
		id, tenantID); err != nil {
		return fmt.Errorf("相関グループの紐付けを外せませんでした: %w", err)
	}

	result, err := tx.Exec(ctx,
		"DELETE FROM incidents WHERE id = $1::uuid AND tenant_id = $2::uuid", id, tenantID)
	if err != nil {
		return err
	}
	if result.RowsAffected() == 0 {
		return fmt.Errorf("not found")
	}
	return tx.Commit(ctx)
}

// ListAlerts returns alerts linked to an incident.
func (s *IncidentStore) ListAlerts(ctx context.Context, incidentID string) ([]*IncidentAlert, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT ia.alert_id,
		       COALESCE(al.title,''),
		       COALESCE(al.severity, 0),
		       COALESCE(al.status,''),
		       COALESCE(ag.hostname,''),
		       COALESCE(al.mitre_technique,''),
		       COALESCE(al.created_at, ia.linked_at),
		       ia.linked_at
		FROM incident_alerts ia
		LEFT JOIN alerts al ON al.id::text = ia.alert_id
		LEFT JOIN agents ag ON ag.id = al.agent_id
		WHERE ia.incident_id = $1
		ORDER BY ia.linked_at DESC`, incidentID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var alerts []*IncidentAlert
	for rows.Next() {
		a := &IncidentAlert{}
		if err := rows.Scan(&a.AlertID, &a.Title, &a.Severity, &a.Status, &a.Hostname, &a.MITRETechnique, &a.CreatedAt, &a.LinkedAt); err != nil {
			continue
		}
		alerts = append(alerts, a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if alerts == nil {
		alerts = []*IncidentAlert{}
	}
	return alerts, nil
}

// LinkAlert adds an alert to an incident.
func (s *IncidentStore) LinkAlert(ctx context.Context, incidentID, alertID string) error {
	_, err := s.pool.Exec(ctx,
		"INSERT INTO incident_alerts (incident_id, alert_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
		incidentID, alertID,
	)
	return err
}

// UnlinkAlert removes an alert from an incident.
func (s *IncidentStore) UnlinkAlert(ctx context.Context, incidentID, alertID string) error {
	_, err := s.pool.Exec(ctx,
		"DELETE FROM incident_alerts WHERE incident_id=$1 AND alert_id=$2",
		incidentID, alertID,
	)
	return err
}

// IncidentNote is a timestamped comment on an incident.
type IncidentNote struct {
	ID         string    `json:"id"`
	IncidentID string    `json:"incident_id"`
	UserID     *string   `json:"user_id,omitempty"`
	UserName   string    `json:"user_name"`
	Body       string    `json:"body"`
	CreatedAt  time.Time `json:"created_at"`
}

// ListNotes returns notes for an incident, newest first.
func (s *IncidentStore) ListNotes(ctx context.Context, incidentID string) ([]*IncidentNote, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT n.id, n.incident_id::text, n.user_id::text,
		       COALESCE(NULLIF(u.full_name,''), u.email, 'System'),
		       n.body, n.created_at
		FROM incident_notes n
		LEFT JOIN users u ON u.id = n.user_id
		WHERE n.incident_id = $1
		ORDER BY n.created_at DESC`, incidentID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var notes []*IncidentNote
	for rows.Next() {
		n := &IncidentNote{}
		var userID *string
		if err := rows.Scan(&n.ID, &n.IncidentID, &userID, &n.UserName, &n.Body, &n.CreatedAt); err != nil {
			continue
		}
		n.UserID = userID
		notes = append(notes, n)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if notes == nil {
		notes = []*IncidentNote{}
	}
	return notes, nil
}

// AddNote inserts a new note on an incident.
func (s *IncidentStore) AddNote(ctx context.Context, incidentID, userID, body string) (*IncidentNote, error) {
	n := &IncidentNote{}
	var uid *string
	err := s.pool.QueryRow(ctx, `
		INSERT INTO incident_notes (incident_id, user_id, body)
		VALUES ($1, $2::uuid, $3)
		RETURNING id, incident_id::text, user_id::text, body, created_at`,
		incidentID, nilIfEmpty(&userID), body,
	).Scan(&n.ID, &n.IncidentID, &uid, &n.Body, &n.CreatedAt)
	if err != nil {
		return nil, err
	}
	n.UserID = uid
	return n, nil
}
