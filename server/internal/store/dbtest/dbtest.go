// Package dbtest は、DB を使うテストのための接続ヘルパです。
//
// **`events` はビューになりました**（migration 469）。テナントを絞る述語が
// 入っているので、`app.tenant_id` を置かない接続からは:
//
//	SELECT  →  0 行（エラーは出ない）
//	INSERT  →  check option 違反で拒否
//
// **RLS と違い、ビューはスーパーユーザも素通りさせません。** `TEST_DATABASE_URL`
// は所有者ロールを指していますが、それでは通りません。
//
// 各パッケージのテストは `pgxpool.New(TEST_DATABASE_URL)` で自前のプールを
// 持っており、そのままだと「イベントを撒いて数える」形のテストが軒並み
// 落ちます（2026-09-04 の実測で cloudruntime / compliance / geoip / hunting /
// ldap / memforensics / netanalysis / scheduler）。ここを 1 か所にして、
// **背景の仕事と同じ名乗り**（`store.SystemTenant`）を張ります。
//
// ★ `internal/store` の RLS 契約テストはここを使いません。あちらは
// **名乗らない接続が 0 行になること**そのものを測っているので、名乗らせて
// しまうと検査が何も見なくなります。
package dbtest

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// systemTenant は「全テナントを見る」名乗り。`store.SystemTenant` と同じ値です。
//
// 定数を写しているのは import の向きのためです（`store` はテストからも
// 使われる大きなパッケージで、ヘルパがそれに依存すると循環しやすい）。
// ずれたら `TestDBTestClaimMatchesStore` が落ちます。
const systemTenant = "system"

// NewSystemPool は「全テナントを見る」名乗りを張った接続プールを返します。
//
// 接続ごとに張ります。プールは接続を作り直すので、1 回だけ `SET` しても
// 2 本目以降には効きません —— **そこが落とし穴で、テストが不安定に落ちる
// 形で出ます**（同じテストが単体では通り、まとめて回すと落ちる）。
func NewSystemPool(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("dbtest: DSN を解釈できません: %w", err)
	}
	cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, "SELECT set_config('app.tenant_id', $1, false)", systemTenant)
		return err
	}
	return pgxpool.NewWithConfig(ctx, cfg)
}
