package tick

import (
	"context"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 「他が実行済み」の報告はプロセスにつき 1 回だけであること。
// **毎周期出すとログが埋まる。一度も出さないと運用から区別できない。**
func TestSkipIsReportedOncePerJob(t *testing.T) {
	skippedOnce.Delete("test_job")
	t.Cleanup(func() { skippedOnce.Delete("test_job") })

	noteSkipped("test_job")
	if _, ok := skippedOnce.Load("test_job"); !ok {
		t.Fatal("1 回目が記録されていません")
	}
	noteSkipped("test_job")
	noteSkipped("test_job")
}

// プールが無い構成では、排他できなくても**仕事は行う**こと。
//
// 排他のために仕事を止めると、DB を持たない構成でそのワーカーが
// 「一度も走らない」になる。重複より静かで悪い壊れ方なので、
// ここは警告して走らせる側に倒している。
func TestExclusiveWithoutPoolStillRuns(t *testing.T) {
	ran := 0
	Exclusive(context.Background(), nil, "test_no_pool", time.Minute,
		func(context.Context) { ran++ })
	if ran != 1 {
		t.Fatalf("プール無しで %d 回走りました（1 回のはず）", ran)
	}
}

// ★**窓を取れたか分からないときは走らせない**こと。
//
// ここを「分からなければ走らせる」にすると、DB が不調な間だけ全インスタンス
// が走る —— **最も混んでいるときに限って重複する**。
func TestExclusiveDoesNotRunWhenTheClaimCannotBeMade(t *testing.T) {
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

	ran := 0
	Exclusive(ctx, pool, "test_broken_claim", time.Minute,
		func(context.Context) { ran++ })
	if ran != 0 {
		t.Fatal("窓を取れたか確かめられないのに走りました。" +
			"**DB が不調な間だけ全インスタンスが走ることになります**")
	}
}

// ★**実際に 1 回しか走らないことは、実 DB でしか測れない。**
//
// 見ているのは PostgreSQL の `INSERT ... ON CONFLICT DO UPDATE ... WHERE` の
// 振る舞いそのものなので、モックで置き換えると**検査したい前提が検査から
// 消える**。
//
// TEST_DATABASE_URL が無ければ skip する。**skip は「通った」ではない。**
// 手元では使い捨ての postgres を立てて回す:
//
//	docker run -d --rm --name t -e POSTGRES_PASSWORD=p -p 55432:5432 postgres:16
//	TEST_DATABASE_URL=postgres://postgres:p@localhost:55432/postgres \
//	  go test ./internal/tick/ -run Exclusive -v
func TestExclusiveRunsOncePerWindow(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL 未設定のため skip（**これは合格ではない**）")
	}
	ctx := context.Background()

	// ★**プールを 2 つ張る。** 重複は「別プロセスが走る」ことで起きるので、
	// 1 つのプールで試すと再現にならない（前身の助言ロック版は 1 プールで
	// 書いたせいで、セッション単位の再入可能性に気づけなかった）。
	newPool := func(name string) *pgxpool.Pool {
		cfg, err := pgxpool.ParseConfig(dsn)
		if err != nil {
			t.Fatalf("%s: DSN を解釈できません: %v", name, err)
		}
		cfg.MaxConns = 1 // 1 インスタンス = 1 セッションとして扱う
		p, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatalf("%s: 接続できません: %v", name, err)
		}
		if err := p.Ping(ctx); err != nil {
			t.Fatalf("%s: ping できません: %v", name, err)
		}
		// **閉じるのは t.Cleanup で登録する。** defer で閉じると、
		// あとから登録した t.Cleanup（印の後片付け）が**閉じたプールに対して
		// 走り、黙って失敗する** —— cleanup は関数の defer の後に動くため。
		// t.Cleanup は LIFO なので、先に登録した close が最後に走る。
		t.Cleanup(p.Close)
		return p
	}
	poolA := newPool("A")
	poolB := newPool("B")

	applyLeaseSchema(t, ctx, poolA)

	const job = "test_window_job"
	if _, err := poolA.Exec(ctx, `DELETE FROM scheduler_leases WHERE job = $1`, job); err != nil {
		t.Fatalf("前回の印を消せません: %v", err)
	}
	t.Cleanup(func() {
		_, _ = poolA.Exec(context.Background(),
			`DELETE FROM scheduler_leases WHERE job = $1`, job)
	})

	const window = time.Hour
	ran := 0

	Exclusive(ctx, poolA, job, window, func(context.Context) { ran++ })
	if ran != 1 {
		t.Fatalf("最初の回が走っていません（ran=%d）", ran)
	}

	// ★**別インスタンスが、数秒後に同じ窓を走らないこと。**
	// 助言ロックはここを止められなかった —— A の走行は一瞬で終わるので、
	// B が来る頃にはロックが空いていた。それが重複の正体だった。
	Exclusive(ctx, poolB, job, window, func(context.Context) { ran++ })
	if ran != 1 {
		t.Fatalf("同じ窓で %d 回走りました（1 回のはず）。"+
			"**これが重複アラートの正体**", ran)
	}

	// 窓が過ぎれば、また走れること。
	//
	// **ここを見ないと「永久に走らない」が合格になる。** 印を消し忘れる/
	// 窓を長く取りすぎる壊れ方は、重複より静かで、外から健全に見える。
	if _, err := poolA.Exec(ctx,
		`UPDATE scheduler_leases SET ran_at = now() - $2::interval WHERE job = $1`,
		job, (2 * window).String()); err != nil {
		t.Fatalf("印を過去にずらせません: %v", err)
	}
	Exclusive(ctx, poolB, job, window, func(context.Context) { ran++ })
	if ran != 2 {
		t.Fatalf("窓が過ぎたのに走りません（ran=%d）。"+
			"**そのワーカーは二度と走らなくなります**", ran)
	}
}

// applyLeaseSchema は migration の SQL をそのまま流す。
//
// ★**表の形をテスト側で書き直さない。** 自前のスキーマを置くと、
// migration に列が足されたときに追随せず、**本番では動かない形のまま
// 緑になる**（この repo で 2 回起きている）。
func applyLeaseSchema(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	const path = "../../migrations/487_scheduler_leases.sql"
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%s を読めません: %v", path, err)
	}
	body := regexp.MustCompile(`(?m)^\s*--.*$`).ReplaceAllString(string(raw), "")
	for _, stmt := range strings.Split(body, ";") {
		if strings.TrimSpace(stmt) == "" {
			continue
		}
		if _, err := pool.Exec(ctx, stmt); err != nil {
			t.Fatalf("migration を適用できません: %v\n%s", err, stmt)
		}
	}
}
