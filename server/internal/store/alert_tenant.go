package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// アラート・インシデントの tenant_id を**端末のテナント**から決めるための部品。
//
// 検知エンジン（api の AlertPipeline、detection の SaveAlert、遡り探索、相関）は
// 'system' を名乗って書くので、INSERT に tenant_id が無いと列の DEFAULT が既定テナント
// （…0001）を入れる（migration 452）。2 件目のテナントに端末を入れると、その端末の
// アラートが既定テナントに入り、本来のテナントの画面に出なかった
// （docs/security/RLS-fail-closed設計.md の Phase 0、
// docs/design/テナントごとの検知ルールとIOC設計.md の段階 0）。

// TenantColumnDefaultSQL は alerts・incidents の tenant_id 列の DEFAULT と同じ式
// （migration 452）。端末から引けなかったときにこれへ落ちるので、**今までと同じ行**に
// なる。列の DEFAULT を変えたらここも変えること（TestTenantDefaultSQLMatchesColumnDefault
// が両方を DB で突き合わせる）。
const TenantColumnDefaultSQL = `COALESCE(NULLIF(NULLIF(current_setting('app.tenant_id', TRUE), ''), 'system')::uuid, '00000000-0000-0000-0000-000000000001'::uuid)`

// AlertTenantFromAgentSQL は、端末の行のテナントを、無ければ列の既定と同じ値を返す
// SQL 式。agentParam は uuid の値になる式（例: "$3::uuid"）。NULL なら既定へ落ちる。
func AlertTenantFromAgentSQL(agentParam string) string {
	return `COALESCE((SELECT ag.tenant_id FROM agents ag WHERE ag.id = ` + agentParam + `), ` + TenantColumnDefaultSQL + `)`
}

// ExplicitTenantSQL は、渡されたテナント（空なら列の既定）を返す SQL 式。
// tenantParam は text の値になる式（例: "$18::text"）。
func ExplicitTenantSQL(tenantParam string) string {
	return `COALESCE(NULLIF(` + tenantParam + `, '')::uuid, ` + TenantColumnDefaultSQL + `)`
}

// rowQuerier は *pgxpool.Pool・pgx.Tx などの QueryRow を持つもの。
type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// LookupAgentTenant は端末のテナントを返す。端末が無い・テナントが空なら ""。
// 呼び手は "" を「列の既定に任せる」と読む（今までの挙動）。
func LookupAgentTenant(ctx context.Context, q rowQuerier, agentID string) (string, error) {
	if agentID == "" || q == nil {
		return "", nil
	}
	if p, ok := q.(*pgxpool.Pool); ok && p == nil {
		return "", nil // 型付きの nil（DB 無しで組んだ単体試験）
	}
	// uuid でない ID（古い送り手の値など）を DB へ渡すと 22P02 で落ちる。端末の行は
	// uuid なので、読めない ID は「端末が無い」と同じに扱う。
	if !isUUID(agentID) {
		return "", nil
	}
	var t *string
	err := q.QueryRow(ctx, `SELECT tenant_id::text FROM agents WHERE id = $1::uuid`, agentID).Scan(&t)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if t == nil {
		return "", nil
	}
	return *t, nil
}
