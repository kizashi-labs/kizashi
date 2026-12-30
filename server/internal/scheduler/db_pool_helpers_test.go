package scheduler

import (
	"context"
	"os"
	"testing"

	"github.com/edr-platform/server/internal/store/dbtest"
	"github.com/jackc/pgx/v5/pgxpool"
)

// 試験用の DB 接続など、package の多くの試験が使う補助。
//
// ★**以前は admin_recipients_test.go にあった。** あのファイルは課金の通知器を
// 名指しで読む試験を含むので公開版（Kizashi）では同梱しない。補助が同じ
// ファイルに居たせいで、補助を使うだけの試験（CPE・CVE 台帳の同期、レポートの
// テナント、脆弱性の警報の重複）まで公開版から外れていた。補助だけをここへ
// 分け、試験の方は公開版でも走らせる（scripts/public-snapshot/EXCLUDE.txt）。

// recipientsPool は TEST_DATABASE_URL の DB へ RLS を素通りする接続を返す。
// 無ければ skip する。
func recipientsPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping DB integration tests")
	}
	pool, err := dbtest.NewSystemPool(context.Background(), dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func has(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
