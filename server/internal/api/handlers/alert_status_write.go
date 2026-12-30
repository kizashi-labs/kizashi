package handlers

import (
	"context"
	"fmt"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"
)

// setAlertStatus は tenantID のアラート ids の状態を status にし、変わったものの
// 状態変更を alert_status_changes に残す。更新した件数を返す。
//
// **状態の変更と、その記録は 1 つの文です。** 以前の POST /alerts/bulk-status と
// POST /alerts/:id/status は alerts の status を直に書き換えるだけで、記録を
// 残していなかった。記録を書くのは store.UpdateAlert（PUT /alerts/:id と、画面の
// 一括操作が使う POST /alerts/bulk-update）だけだった。この 2 本は画面からは
// 呼ばれていない（BulkAlertActions はどこからも使われていない）が、API として
// 開いており、通れば MTTR と SLA の応答・解決の時刻（alertSLA）の材料が欠ける。
//
// 変更前の状態は行を錠で押さえて読む（FOR UPDATE）。押さえずに読むと、同じ
// アラートを同時に変えたとき、後から通った方が古い状態を「変更前」として記録する
// （手元の 2 接続で再現: 両方が open→resolved を書く／resolved→investigating が
// open→investigating と記録される）。錠は ID の順に取り、重なる一括操作が
// 互いに待ち合って止まらないようにする。
//
// テナントで絞る。alerts は RLS の内側だが、所有者接続では効かない。他テナントの
// ID は数えずに飛ばす（存在しない ID と同じ扱い）。
func setAlertStatus(ctx context.Context, pool *pgxpool.Pool, tenantID string, ids []string, status, changedBy string) (int64, error) {
	var updated int64
	err := pool.QueryRow(ctx, `
		WITH prev AS (
			SELECT id, status FROM alerts
			 WHERE id = ANY($2::uuid[]) AND tenant_id = $1::uuid
			 ORDER BY id
			   FOR UPDATE
		), upd AS (
			UPDATE alerts a
			   SET status = $3, updated_at = NOW()
			  FROM prev
			 WHERE a.id = prev.id
			RETURNING a.id, prev.status AS from_status
		), ins AS (
			INSERT INTO alert_status_changes (alert_id, from_status, to_status, changed_by)
			SELECT id, from_status, $3, $4 FROM upd
			 WHERE from_status IS DISTINCT FROM $3
		)
		-- 変更を書く CTE（upd・ins）は参照しなくても必ず 1 回走る。
		SELECT COUNT(*) FROM upd`,
		tenantID, ids, status, changedBy).Scan(&updated)
	if err != nil {
		return 0, fmt.Errorf("アラートの状態を変えられません: %w", err)
	}
	return updated, nil
}

// statusChangedBy は状態変更の記録に残す変更者（操作した利用者の ID）。
// 利用者が分からなければ "system"。
//
// store.UpdateAlert は同じ列に担当者の ID を入れている（変更者ではない）。
// どちらも読み手は履歴の表示（GET /alerts/:id/history）だけで、絞り込みには
// 使われていない。
func statusChangedBy(c *gin.Context) string {
	if v, ok := c.Get("user_id"); ok {
		if s, _ := v.(string); s != "" {
			return s
		}
	}
	return "system"
}
