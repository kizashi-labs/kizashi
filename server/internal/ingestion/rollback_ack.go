package ingestion

import (
	"context"
	"log/slog"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/edr-platform/server/internal/rollback"
)

// execer is the part of *pgxpool.Pool this file needs (so it can be faked).
type execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// markRollbackReverted closes the remediation journal for one acknowledged command.
//
// **台帳の「復元済み」は、ここでしか立ちません。** 以前は API が送出に
// 成功した時点で `reverted = TRUE` を書いていました —— NATS への publish は
// ほぼ必ず成功するので、**実機にファイルが残ったままでも台帳は「復元済み」**
// になります（しかも当時はコマンド自体が中継で捨てられていた）。
//
// 行を選ぶ鍵は `response_actions.details` に入れた 2 つのキーだけです
// （rollback.DetailIncidentID / DetailPath）。ロールバック以外の ACK では
// どちらも NULL なので、この UPDATE は 0 行で終わります。
//
// **success の ACK だけで呼ぶこと。** failure や timeout で呼ぶと、
// 失敗した操作が「復元済み」になります。
func markRollbackReverted(ctx context.Context, db execer, commandID string) {
	if db == nil || commandID == "" {
		return
	}
	tag, err := db.Exec(ctx, `
		UPDATE remediation_journal j
		   SET reverted = TRUE, reverted_at = NOW()
		  FROM response_actions ra
		 WHERE ra.id = $1
		   AND ra.details ->> '`+rollback.DetailIncidentID+`' IS NOT NULL
		   AND j.incident_id = ra.details ->> '`+rollback.DetailIncidentID+`'
		   AND j.path        = ra.details ->> '`+rollback.DetailPath+`'
		   AND j.reverted = FALSE
	`, commandID)
	if err != nil {
		// 台帳が閉じられないだけで、実機の操作は成功している。
		// **黙らない** —— 残らなければ「やっていない」と区別が付かない。
		slog.Warn("ロールバックの台帳を閉じられませんでした（実機では成功しています）",
			"command_id", commandID, "error", err)
		return
	}
	if tag.RowsAffected() > 0 {
		slog.Info("ロールバックを台帳に記録しました（端末の ACK による）",
			"command_id", commandID, "rows", tag.RowsAffected())
	}
}
