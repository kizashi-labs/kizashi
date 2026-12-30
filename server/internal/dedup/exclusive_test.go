package dedup

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/tick"
)

// 重複排除はクラスタ全体で 1 窓 1 回だけ走る。
//
// Helm の既定では api が 2 レプリカで、この重複排除はその両方で動いていた。
// 同じ群を 2 つが同時に処理すると dedup_count が二重に足され、統合先の
// 付け替え（repointMerged）が入れ違う（#1265 のレビュー）。
//
// 2 つの AlertDeduplicator を同じ DB に向け、Run と同じ呼び方（alertDedupJob・
// interval）で 1 つ目が走った直後に 2 つ目を回す。2 つ目は窓を取れずに
// **何もしない**ことを、統合されずに残る行で確かめる。Run が実際にこの呼び方を
// していることは TestRunTakesTheClusterWideLease が見る。
func TestASecondReplicaStandsDownWithinTheWindow(t *testing.T) {
	first, pool, agentID := dedupFixture(t)
	ctx := context.Background()

	clearLease := func() {
		if _, err := pool.Exec(context.Background(),
			`DELETE FROM scheduler_leases WHERE job = 'alert_dedup'`); err != nil {
			t.Fatalf("clear lease: %v", err)
		}
	}
	clearLease()
	t.Cleanup(clearLease)

	// 1 つ目: 窓を取って統合する
	seedAlert(t, pool, agentID, "excl-first", 5, "", 30)
	seedAlert(t, pool, agentID, "excl-first", 5, "", 20)
	tick.Exclusive(ctx, pool, alertDedupJob, first.interval, first.tick)
	if n := openCount(t, pool, agentID, "excl-first"); n != 1 {
		t.Fatalf("1 つ目のレプリカが統合していない（open %d 件、期待 1）", n)
	}

	// 2 つ目: 同じ窓の中なので譲る。新しい重複は畳まれずに残る
	second := NewAlertDeduplicator(pool)
	seedAlert(t, pool, agentID, "excl-second", 5, "", 10)
	seedAlert(t, pool, agentID, "excl-second", 5, "", 5)
	tick.Exclusive(ctx, pool, alertDedupJob, second.interval, second.tick)
	if n := openCount(t, pool, agentID, "excl-second"); n != 2 {
		t.Errorf("2 つ目のレプリカが同じ窓で走った（open %d 件、期待 2）。"+
			"レプリカごとに重複排除が走り、dedup_count が二重に足される", n)
	}

	// 窓が明けたら（印を消して模す）、2 つ目も走る
	clearLease()
	tick.Exclusive(ctx, pool, alertDedupJob, second.interval, second.tick)
	if n := openCount(t, pool, agentID, "excl-second"); n != 1 {
		t.Errorf("窓が明けても走らない（open %d 件、期待 1）", n)
	}
}

func openCount(t *testing.T, pool *pgxpool.Pool, agentID, title string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(),
		`SELECT count(*) FROM alerts WHERE agent_id=$1::uuid AND title=$2 AND status='open'`,
		agentID, title).Scan(&n); err != nil {
		t.Fatalf("count open: %v", err)
	}
	return n
}

// Run の ticker の枝が tick.Exclusive(…, alertDedupJob, …) を呼んでいること。
//
// 上のテストは Run と同じ呼び方を直接叩くので、Run が tick.Run に戻っても
// 通ってしまう。周期ワーカーの検査（internal/tick）は tick.Run も
// tick.Exclusive も「記録している」として通すので、そちらでも拾えない。
// レプリカごとに走らないことは、ここで Run の中身を読んで押さえる。
func TestRunTakesTheClusterWideLease(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "alert_dedup.go", nil, 0)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	found := false
	ast.Inspect(f, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "Run" || fn.Recv == nil {
			return true
		}
		ast.Inspect(fn.Body, func(m ast.Node) bool {
			call, ok := m.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, ok := sel.X.(*ast.Ident)
			if !ok || pkg.Name != "tick" || sel.Sel.Name != "Exclusive" || len(call.Args) < 3 {
				return true
			}
			if id, ok := call.Args[2].(*ast.Ident); ok && id.Name == "alertDedupJob" {
				found = true
			}
			return true
		})
		return false
	})
	if !found {
		t.Error("AlertDeduplicator.Run が tick.Exclusive(ctx, pool, alertDedupJob, …) を呼んでいません。" +
			"レプリカごとに重複排除が走り、dedup_count が二重に足されます")
	}
}
