package store_test

import (
	"context"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/store"
)

// セキュリティ予算の往復を、**実際の DB で**確かめます。
//
// 表は migration 114 で作られていましたが、読み書きするものがありません
// でした。ここで見るのは「経路が在るか」ではなく、**入れた値がそのまま
// 出てくるか**と、**支出の合計がずれないか**です。
//
// `TEST_DATABASE_URL` が無ければ skip します —— **skip は緑ではありません。**
// CI は DB 付きで走らせます。

func budgetPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL が無いので skip します（これは合格ではありません）")
	}
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)
	if _, err := pool.Exec(context.Background(),
		"TRUNCATE security_budget_transactions, security_budget_items CASCADE"); err != nil {
		t.Fatalf("truncate（migration 114 が当たっていますか）: %v", err)
	}
	return pool
}

func TestBudgetItemRoundTrips(t *testing.T) {
	ctx := context.Background()
	s := store.NewSecurityBudgetStore(budgetPool(t))

	in := store.BudgetItem{
		FiscalYear: 2026, Category: "tools", Name: "EDR ライセンス",
		Vendor: "Kizashi", Allocated: 1200000, Spent: 0, Notes: "年間契約",
	}
	created, err := s.CreateItem(ctx, in)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if created.Name != in.Name || created.Vendor != in.Vendor ||
		created.Category != in.Category || created.Allocated != in.Allocated {
		t.Errorf("入れた値と違うものが返りました: %+v", created)
	}
	// **`transactions` は nil ではなく空配列であること。** nil だと JSON が
	// `null` になり、画面の `.map` が落ちます。
	if created.Transactions == nil {
		t.Error("transactions が nil です。JSON が null になり画面が落ちます")
	}

	sum, err := s.SummaryForYear(ctx, 2026)
	if err != nil {
		t.Fatalf("summary: %v", err)
	}
	if len(sum.Items) != 1 || sum.TotalAllocated != 1200000 || sum.TotalSpent != 0 {
		t.Errorf("集計が合いません: %+v", sum)
	}
	// 別の年には出ないこと。
	other, err := s.SummaryForYear(ctx, 2025)
	if err != nil {
		t.Fatalf("summary 2025: %v", err)
	}
	if len(other.Items) != 0 {
		t.Errorf("2025 に 2026 の項目が出ています: %+v", other.Items)
	}
}

// **明細を足したら `spent` も同じだけ動くこと。**
//
// 別々に書くと、明細の合計と `spent` がずれます。ずれた予算は
// 「使い切っていないのに使い切ったように見える」か、その逆になり、
// どちらも次の期の申請の根拠になります。
func TestTransactionMovesSpentByTheSameAmount(t *testing.T) {
	ctx := context.Background()
	s := store.NewSecurityBudgetStore(budgetPool(t))

	item, err := s.CreateItem(ctx, store.BudgetItem{
		FiscalYear: 2026, Category: "training", Name: "SOC 研修", Allocated: 500000,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	for _, amt := range []float64{120000, 30000} {
		if _, found, err := s.AddTransaction(ctx, item.ID,
			store.BudgetTransaction{Amount: amt, Description: "受講料"}); err != nil || !found {
			t.Fatalf("add tx %v: found=%v err=%v", amt, found, err)
		}
	}

	sum, err := s.SummaryForYear(ctx, 2026)
	if err != nil {
		t.Fatalf("summary: %v", err)
	}
	if len(sum.Items) != 1 {
		t.Fatalf("項目が %d 件です", len(sum.Items))
	}
	got := sum.Items[0]
	if got.Spent != 150000 {
		t.Errorf("spent が %v です（明細の合計は 150000）。**明細と支出がずれています**", got.Spent)
	}
	if sum.TotalSpent != 150000 {
		t.Errorf("total_spent が %v です", sum.TotalSpent)
	}
	if len(got.Transactions) != 2 {
		t.Errorf("明細が %d 件です（2 件入れました）", len(got.Transactions))
	}
}

// 無い項目への操作を「成功」と答えないこと。
func TestMissingBudgetItemIsNotSuccess(t *testing.T) {
	ctx := context.Background()
	s := store.NewSecurityBudgetStore(budgetPool(t))
	const ghost = "00000000-0000-0000-0000-000000000000"

	if _, found, err := s.UpdateItem(ctx, ghost, store.BudgetItem{
		FiscalYear: 2026, Category: "tools", Name: "x",
	}); err != nil || found {
		t.Errorf("無い項目の更新が found=%v err=%v。**押した人には保存できたように見えます**", found, err)
	}
	if found, err := s.DeleteItem(ctx, ghost); err != nil || found {
		t.Errorf("無い項目の削除が found=%v err=%v", found, err)
	}
	if _, found, err := s.AddTransaction(ctx, ghost,
		store.BudgetTransaction{Amount: 1}); err != nil || found {
		t.Errorf("無い項目への明細追加が found=%v err=%v", found, err)
	}
}

// 削除は明細ごと消えること（ON DELETE CASCADE）。
func TestDeletingAnItemTakesItsTransactions(t *testing.T) {
	ctx := context.Background()
	pool := budgetPool(t)
	s := store.NewSecurityBudgetStore(pool)

	item, err := s.CreateItem(ctx, store.BudgetItem{
		FiscalYear: 2026, Category: "compliance", Name: "監査対応", Allocated: 100,
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, found, err := s.AddTransaction(ctx, item.ID,
		store.BudgetTransaction{Amount: 50}); err != nil || !found {
		t.Fatalf("add tx: found=%v err=%v", found, err)
	}
	if found, err := s.DeleteItem(ctx, item.ID); err != nil || !found {
		t.Fatalf("delete: found=%v err=%v", found, err)
	}

	var n int
	if err := pool.QueryRow(ctx,
		"SELECT count(*) FROM security_budget_transactions WHERE budget_item_id = $1::uuid",
		item.ID).Scan(&n); err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 0 {
		t.Errorf("明細が %d 件残っています。**持ち主の居ない支出記録です**", n)
	}
}
