package tick

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// ★**排他の表が無い配備で、仕事が一度も走らなくならないこと。**
//
// `scheduler_leases` を作るのは migration 487 で、それを適用するのは
// `cmd/api`（`RUN_MIGRATIONS=true`）だけである。`cmd/detection` は migration を
// 流さないので、detection だけの配備では表が無い。表が無いと `claimWindow` は
// 42P01 で失敗し、「取れたか分からないなら走らせない」に落ちて、
// `tick.Exclusive` を使う 7 本のワーカーが**永久に一度も走らない**。
//
// 表を落として確かめるわけにはいかない（CI は共有の DB を使う）。
// **代わりに search_path を空の schema に向ける** —— 表は在るが見えない、
// つまり配備で起きているのと同じ 42P01 になる。
func TestExclusiveRunsWhenTheLeaseTableIsMissing(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL 未設定のため skip（**これは合格ではない**）")
	}
	ctx := context.Background()

	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatalf("接続文字列を読めません: %v", err)
	}
	// 実在しない schema だけを見せる。public を外すので scheduler_leases は
	// 解決できない。
	cfg.ConnConfig.RuntimeParams["search_path"] = "tick_no_lease_table"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("接続できません: %v", err)
	}
	defer pool.Close()

	// 前提: この pool では本当に 42P01 が返ること。ここが別のエラーだと、
	// 下の「走った」は別の理由で成り立ってしまう。
	_, cerr := claimWindow(ctx, pool, "test_missing_table", time.Minute)
	if cerr == nil {
		t.Fatal("premise broken: 表が見えないのに claimWindow が成功しました")
	}
	if !missingLeaseTable(cerr) {
		t.Fatalf("premise broken: 42P01 ではありません: %v", cerr)
	}

	noLeaseTableOnce.Delete("test_missing_table")
	t.Cleanup(func() { noLeaseTableOnce.Delete("test_missing_table") })

	ran := 0
	Exclusive(ctx, pool, "test_missing_table", time.Minute,
		func(context.Context) { ran++ })
	if ran != 1 {
		t.Fatalf("表が無いときに %d 回走りました（1 回のはず）—— "+
			"0 回だと、migration を流していない配備でこの仕事が永久に走りません", ran)
	}
}

// 「表が無い」と「DB が不調」を混ぜないこと。
//
// 混ぜると、DB が一時的に落ちている間だけ全インスタンスが走る ——
// **最も混んでいるときに限って重複する**（#1213 がそれを避けた理由）。
func TestABrokenConnectionIsNotTreatedAsAMissingTable(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL 未設定のため skip（**これは合格ではない**）")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("接続できません: %v", err)
	}
	pool.Close() // 閉じたプールでは問い合わせが失敗する

	_, cerr := claimWindow(ctx, pool, "test_closed_pool", time.Minute)
	if cerr == nil {
		t.Fatal("premise broken: 閉じたプールで claimWindow が成功しました")
	}
	if missingLeaseTable(cerr) {
		t.Fatal("閉じたプールのエラーを「表が無い」と読みました。" +
			"DB 不調のときに全インスタンスが走ります")
	}

	ran := 0
	Exclusive(ctx, pool, "test_closed_pool", time.Minute,
		func(context.Context) { ran++ })
	if ran != 0 {
		t.Fatal("窓を取れたか確かめられないのに走りました")
	}
}
