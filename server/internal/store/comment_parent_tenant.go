package store

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// コメントの表（alert_comments / incident_comments）と、同じ形の incident_notes /
// incident_alerts / alert_status_changes はテナント列も RLS も持たず、
// 親（alerts / incidents）の ID だけで引く。親は RLS で守られているが、コメントの
// 経路は親を一度も引かずに子の表を直接読み書きするので、**他テナントの親の UUID を
// 書けば、そのコメントを読み・足し・消せた**（台帳 P1-4 残 6）。
//
// 子の表に列を足す代わりに、子へ触る前に親のテナントを確かめる。親の行が無い、
// または別テナントのものなら false（呼び出し側は 404）。

// parentIDs は親の ID とテナントを uuid として読む。どちらかが uuid でなければ false
// （その親は無い）。**列を `::text` にして比べると索引が使えず**、alerts（数十万行）を
// 毎回全件走査します —— 一括更新では ID の数だけ。大文字の UUID も別物になります。
func parentIDs(id, tenantID string) (uuid.UUID, uuid.UUID, bool) {
	pid, perr := uuid.Parse(id)
	tid, terr := uuid.Parse(tenantID)
	return pid, tid, perr == nil && terr == nil
}

func alertInTenant(ctx context.Context, pool *pgxpool.Pool, alertID, tenantID string) bool {
	pid, tid, ok := parentIDs(alertID, tenantID)
	if !ok {
		return false
	}
	var one int
	err := pool.QueryRow(ctx,
		`SELECT 1 FROM alerts WHERE id = $1 AND tenant_id = $2`, pid, tid).Scan(&one)
	return err == nil
}

// AlertInTenant は、アラートが tenantID のものかを答える（コメントの前に確かめる）。
func (s *AlertStore) AlertInTenant(ctx context.Context, alertID, tenantID string) bool {
	return alertInTenant(ctx, s.pool, alertID, tenantID)
}

// AlertInTenant は、アラートが tenantID のものかを答える（コメントの前に確かめる）。
func (s *AlertCommentStore) AlertInTenant(ctx context.Context, alertID, tenantID string) bool {
	return alertInTenant(ctx, s.pool, alertID, tenantID)
}

func incidentInTenant(ctx context.Context, pool *pgxpool.Pool, incidentID, tenantID string) bool {
	var one int
	pid, tid, ok := parentIDs(incidentID, tenantID)
	if !ok {
		return false
	}
	err := pool.QueryRow(ctx,
		`SELECT 1 FROM incidents WHERE id = $1 AND tenant_id = $2`, pid, tid).Scan(&one)
	return err == nil
}

// IncidentInTenant は、インシデントが tenantID のものかを答える（コメントの前に確かめる）。
func (s *IncidentCommentStore) IncidentInTenant(ctx context.Context, incidentID, tenantID string) bool {
	return incidentInTenant(ctx, s.pool, incidentID, tenantID)
}

// IncidentInTenant は、インシデントが tenantID のものかを答える（メモ・紐付け・
// タイムラインの前に確かめる。incident_notes / incident_alerts も RLS を持たない）。
func (s *IncidentStore) IncidentInTenant(ctx context.Context, incidentID, tenantID string) bool {
	return incidentInTenant(ctx, s.pool, incidentID, tenantID)
}

// AlertInTenant は、アラートが tenantID のものかを答える（インシデントへの紐付けの前に確かめる）。
func (s *IncidentStore) AlertInTenant(ctx context.Context, alertID, tenantID string) bool {
	return alertInTenant(ctx, s.pool, alertID, tenantID)
}
