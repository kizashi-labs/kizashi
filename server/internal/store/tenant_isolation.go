package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
)

// ─── テナント分離が「実際に効いているか」────────────────────────────────
//
// **方針を書いただけでは分離は効きません。**
//
// migration 451/453/454/455 で agents / alerts / incidents / users の RLS から
// エスケープ節を落とし、`app.tenant_id` を名乗らない接続はどれも読めない形に
// しました（台帳 P1-5）。ただし **PostgreSQL のスーパーユーザは RLS を
// 無条件で素通りします。** FORCE RLS が効くのは「所有者」に対してであって、
// スーパーユーザには効きません。
//
// 既定の配備は `POSTGRES_USER: edr`（公式イメージではスーパーユーザ）の 1 本 DSN で、
// `cmd/api` は `APP_DATABASE_URL` が未設定なら**黙って**そこへフォールバックします:
//
//	appDBURL := getEnv("APP_DATABASE_URL", dbURL)
//
// つまり最終有効化（`edr_app` にパスワードを付け、`APP_DATABASE_URL` を設定する）
// を**していない間、書いた方針は 1 行も効いていません**（台帳 P1-4 の「残」）。
// そして、そのことは**どこにも出ていませんでした** —— ログにも指標にも画面にも。
//
// これは P1-9 で踏んだのと同じ形です。検査は正しく、判定も正しいのに、
// **出す先が無いので誰も気づかない。** 分離が効いていないことは、
// 効いていないと分かる形で出ていなければ意味がありません。

// TenantIsolationState は実行時接続でテナント分離が効いているかを表します。
type TenantIsolationState struct {
	// Role は実行時接続のロール名。
	Role string
	// BypassesRLS は、そのロールが RLS を素通りするか（スーパーユーザまたは BYPASSRLS）。
	BypassesRLS bool
	// ForcedTables は RLS が強制されている表の数。方針が載っているかの目安。
	ForcedTables int

	// ProbeError は**検査自体ができなかった**とき。
	// 「効いていない」と「確かめられなかった」を混ぜないための欄です。
	ProbeError string
}

// Enforced は「この接続でテナント分離が実際に効くか」を返します。
func (s TenantIsolationState) Enforced() bool {
	return s.ProbeError == "" && !s.BypassesRLS && s.ForcedTables > 0
}

// Reason は効いていない理由を、運用者がそのまま動ける言葉で返します。
func (s TenantIsolationState) Reason() string {
	switch {
	case s.ProbeError != "":
		// 「確かめられなかった」を「効いている」とも「効いていない」とも言わない。
		return "テナント分離の状態を確認できません: " + s.ProbeError
	case s.BypassesRLS:
		return fmt.Sprintf("実行時のロール %q は RLS を素通りします（スーパーユーザまたは BYPASSRLS）。"+
			"テナント分離は効いていません。APP_DATABASE_URL を edr_app に向けてください"+
			"（docs/ops/RLSテナント分離有効化ランブック.md）", s.Role)
	case s.ForcedTables == 0:
		return "RLS が強制されている表がありません（マイグレーション未適用の可能性があります）"
	}
	return ""
}

// CheckTenantIsolation inspects the *runtime* pool — the one handlers actually
// query through. 所有者接続で測っても意味がありません。
func CheckTenantIsolation(ctx context.Context, pool *pgxpool.Pool) TenantIsolationState {
	var st TenantIsolationState
	if pool == nil {
		st.ProbeError = "実行時のプールがありません"
		return st
	}

	const q = `SELECT current_user,
	                  COALESCE((SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user), false),
	                  (SELECT count(*) FROM pg_class WHERE relforcerowsecurity AND relkind = 'r')`
	if err := pool.QueryRow(ctx, q).Scan(&st.Role, &st.BypassesRLS, &st.ForcedTables); err != nil {
		st.ProbeError = err.Error()
	}
	return st
}
