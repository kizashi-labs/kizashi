package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// セキュリティ予算。表は migration 114 で作られていましたが、**読み書きする
// ものが 3 年ちかく存在しませんでした** —— 画面
// (`app/admin/security-budget/page.tsx`) は `/api/v1/admin/security-budget`
// を呼び、サーバに登録が無いので 404 を受けて空表示になります。
//
// **表は画面の型とそのまま一致します。** `security_budget_items` の
// `fiscal_year` / `category` / `name` / `vendor` / `allocated` / `spent` /
// `notes` は、画面の `BudgetItem` と 1 対 1 です。取引明細も
// `security_budget_transactions` にあります。作った人は schema まで
// 書いて止めたようです。
//
// **`tenant_id` はありません（migration 114 の時点で持っていません）。**
// 足すと RLS ラチェット・`rlsTables`・`dbFreeRoutes` の 3 台帳が連鎖して
// 動くので、ここでは表の形に従います。配布は顧客ごと 1 インスタンスの
// 単一テナントなので、いまの構成では実害はありません。**マルチテナントに
// するなら、この表も 027 と同じ multi-tenant 化が要ります。**

// BudgetItem is one line of the security budget.
type BudgetItem struct {
	ID           string              `json:"id"`
	FiscalYear   int                 `json:"fiscal_year"`
	Category     string              `json:"category"`
	Name         string              `json:"name"`
	Vendor       string              `json:"vendor"`
	Allocated    float64             `json:"allocated"`
	Spent        float64             `json:"spent"`
	Notes        string              `json:"notes"`
	Transactions []BudgetTransaction `json:"transactions"`
}

// BudgetTransaction is one spend recorded against an item.
type BudgetTransaction struct {
	ID           string    `json:"id"`
	BudgetItemID string    `json:"budget_item_id"`
	Amount       float64   `json:"amount"`
	Description  string    `json:"description"`
	Date         string    `json:"date"`
	CreatedAt    time.Time `json:"created_at"`
}

// BudgetSummary is what the console reads: the year, its totals, and the items.
type BudgetSummary struct {
	FiscalYear     int          `json:"fiscal_year"`
	TotalAllocated float64      `json:"total_allocated"`
	TotalSpent     float64      `json:"total_spent"`
	Items          []BudgetItem `json:"items"`
}

// SecurityBudgetStore reads and writes the security budget.
type SecurityBudgetStore struct{ pool *pgxpool.Pool }

// NewSecurityBudgetStore creates a SecurityBudgetStore.
func NewSecurityBudgetStore(pool *pgxpool.Pool) *SecurityBudgetStore {
	return &SecurityBudgetStore{pool: pool}
}

// SummaryForYear returns the items for a fiscal year with their transactions.
//
// **合計は行から数えます。** 別に持っている数字を返すと、明細を足しても
// 合計に届かない画面になります（どちらが正しいのか、見る人には分かりません）。
func (s *SecurityBudgetStore) SummaryForYear(ctx context.Context, year int) (*BudgetSummary, error) {
	out := &BudgetSummary{FiscalYear: year, Items: []BudgetItem{}}

	rows, err := s.pool.Query(ctx, `
		SELECT id::text, fiscal_year, category, name, COALESCE(vendor,''),
		       allocated::float8, spent::float8, COALESCE(notes,'')
		  FROM security_budget_items
		 WHERE fiscal_year = $1
		 ORDER BY category, name`, year)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	byID := map[string]int{}
	for rows.Next() {
		var it BudgetItem
		if err := rows.Scan(&it.ID, &it.FiscalYear, &it.Category, &it.Name,
			&it.Vendor, &it.Allocated, &it.Spent, &it.Notes); err != nil {
			return nil, err
		}
		it.Transactions = []BudgetTransaction{}
		byID[it.ID] = len(out.Items)
		out.Items = append(out.Items, it)
	}
	// **部分結果を一年分として返しません。** 途中で切れた行を合計すると、
	// 予算が余っているように見えます。
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out.Items) == 0 {
		return out, nil
	}

	txRows, err := s.pool.Query(ctx, `
		SELECT t.id::text, t.budget_item_id::text, t.amount::float8,
		       COALESCE(t.description,''), t.date::text, t.created_at
		  FROM security_budget_transactions t
		  JOIN security_budget_items i ON i.id = t.budget_item_id
		 WHERE i.fiscal_year = $1
		 ORDER BY t.date DESC, t.created_at DESC`, year)
	if err != nil {
		return nil, err
	}
	defer txRows.Close()
	for txRows.Next() {
		var t BudgetTransaction
		if err := txRows.Scan(&t.ID, &t.BudgetItemID, &t.Amount,
			&t.Description, &t.Date, &t.CreatedAt); err != nil {
			return nil, err
		}
		if i, ok := byID[t.BudgetItemID]; ok {
			out.Items[i].Transactions = append(out.Items[i].Transactions, t)
		}
	}
	if err := txRows.Err(); err != nil {
		return nil, err
	}

	for _, it := range out.Items {
		out.TotalAllocated += it.Allocated
		out.TotalSpent += it.Spent
	}
	return out, nil
}

// CreateItem inserts a budget line and returns it.
func (s *SecurityBudgetStore) CreateItem(ctx context.Context, in BudgetItem) (*BudgetItem, error) {
	row := s.pool.QueryRow(ctx, `
		INSERT INTO security_budget_items
		       (fiscal_year, category, name, vendor, allocated, spent, notes)
		VALUES ($1, $2, $3, NULLIF($4,''), $5, $6, NULLIF($7,''))
		RETURNING id::text, fiscal_year, category, name, COALESCE(vendor,''),
		          allocated::float8, spent::float8, COALESCE(notes,'')`,
		in.FiscalYear, in.Category, in.Name, in.Vendor, in.Allocated, in.Spent, in.Notes)
	var out BudgetItem
	if err := row.Scan(&out.ID, &out.FiscalYear, &out.Category, &out.Name,
		&out.Vendor, &out.Allocated, &out.Spent, &out.Notes); err != nil {
		return nil, err
	}
	out.Transactions = []BudgetTransaction{}
	return &out, nil
}

// UpdateItem replaces a budget line, reporting whether it existed.
func (s *SecurityBudgetStore) UpdateItem(ctx context.Context, id string, in BudgetItem) (*BudgetItem, bool, error) {
	row := s.pool.QueryRow(ctx, `
		UPDATE security_budget_items
		   SET fiscal_year = $2, category = $3, name = $4, vendor = NULLIF($5,''),
		       allocated = $6, spent = $7, notes = NULLIF($8,''), updated_at = NOW()
		 WHERE id = $1::uuid
		RETURNING id::text, fiscal_year, category, name, COALESCE(vendor,''),
		          allocated::float8, spent::float8, COALESCE(notes,'')`,
		id, in.FiscalYear, in.Category, in.Name, in.Vendor, in.Allocated, in.Spent, in.Notes)
	var out BudgetItem
	err := row.Scan(&out.ID, &out.FiscalYear, &out.Category, &out.Name,
		&out.Vendor, &out.Allocated, &out.Spent, &out.Notes)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, false, nil
		}
		return nil, false, err
	}
	out.Transactions = []BudgetTransaction{}
	return &out, true, nil
}

// DeleteItem removes a budget line, reporting whether it existed.
//
// 取引明細は `ON DELETE CASCADE` で一緒に消えます（migration 114）。
func (s *SecurityBudgetStore) DeleteItem(ctx context.Context, id string) (bool, error) {
	ct, err := s.pool.Exec(ctx,
		"DELETE FROM security_budget_items WHERE id = $1::uuid", id)
	if err != nil {
		return false, err
	}
	return ct.RowsAffected() > 0, nil
}

// AddTransaction records a spend and moves the item's `spent` by the same
// amount, in one transaction.
//
// **2 つを別々に書くと、明細の合計と `spent` がずれます。** ずれた予算は
// 「使い切っていないのに使い切ったように見える」か、その逆になります ——
// どちらも、次の期の申請の根拠になります。
func (s *SecurityBudgetStore) AddTransaction(ctx context.Context, itemID string, t BudgetTransaction) (*BudgetTransaction, bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var out BudgetTransaction
	err = tx.QueryRow(ctx, `
		INSERT INTO security_budget_transactions (budget_item_id, amount, description, date)
		SELECT i.id, $2, NULLIF($3,''), COALESCE(NULLIF($4,'')::date, CURRENT_DATE)
		  FROM security_budget_items i
		 WHERE i.id = $1::uuid
		RETURNING id::text, budget_item_id::text, amount::float8,
		          COALESCE(description,''), date::text, created_at`,
		itemID, t.Amount, t.Description, t.Date).
		Scan(&out.ID, &out.BudgetItemID, &out.Amount, &out.Description, &out.Date, &out.CreatedAt)
	if err != nil {
		// **0 行 INSERT を成功と読みません。** SELECT が空になるのは
		// その予算項目が無いときで、黙って通すと明細だけが消えます。
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, false, nil
		}
		return nil, false, err
	}

	if _, err := tx.Exec(ctx,
		"UPDATE security_budget_items SET spent = spent + $2, updated_at = NOW() WHERE id = $1::uuid",
		itemID, t.Amount); err != nil {
		return nil, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, false, err
	}
	return &out, true, nil
}
