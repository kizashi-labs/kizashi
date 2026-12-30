package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// 管理画面から見た保存済み検索。
//
// **表 `saved_searches` は migration 251 からあり、`/api/v1/search/saved` が
// 既に読み書きしています。** 足りなかったのは管理画面のぶんだけ ——
// 説明文・共有・実行回数・最終実行（migration 472 で追加）と、
// 更新と実行の経路です。
//
// ★**`category` は `page` 列です。** 画面の `Category`
// （alerts / events / endpoints / network）と `page` の値域は同じなので、
// 列を増やさず名前だけを合わせています。**同じ事実を 2 列に分けると、
// どちらが正かを毎回決めることになります。**

// AdminSavedSearch is one saved search as the admin console shows it.
type AdminSavedSearch struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Query       string  `json:"query"`
	Category    string  `json:"category"`
	Description string  `json:"description"`
	CreatedBy   string  `json:"created_by"`
	CreatedAt   string  `json:"created_at"`
	LastRun     *string `json:"last_run"`
	RunCount    int     `json:"run_count"`
	Shared      bool    `json:"shared"`
}

// SavedSearchAdminStore reads and writes saved searches for the admin console.
type SavedSearchAdminStore struct{ pool *pgxpool.Pool }

// NewSavedSearchAdminStore creates a SavedSearchAdminStore.
func NewSavedSearchAdminStore(pool *pgxpool.Pool) *SavedSearchAdminStore {
	return &SavedSearchAdminStore{pool: pool}
}

// SavedSearchCategories are the four the console offers; they are also the
// values `page` may take.
var SavedSearchCategories = map[string]bool{
	"alerts": true, "events": true, "endpoints": true, "network": true,
}

// savedSearchCols is the column list every read shares.
//
// **users に username はありません**（実物は full_name と email）。最初
// u.username と書いて、全操作が 42703 で 500 になりました。表示は
// 氏名 → メール → 生の user_id の順に落とします。**空文字にはしません**
// —— 作成者が空欄の一覧は「誰のものか分からない検索」に見えます。
//
// （注記を SQL の中に書かないこと。Go の raw 文字列はバッククォートで
// 閉じるので、SQL コメントに識別子をバッククォートで囲むと**そこで
// 文字列が終わり**、残りがコードとして解釈されます。）
const savedSearchCols = `
	s.id::text, s.name, s.query, s.page,
	COALESCE(s.description,''),
	COALESCE(NULLIF(u.full_name,''), NULLIF(u.email,''), s.user_id),
	s.created_at, s.last_run, s.run_count, s.shared`

func scanSavedSearch(row pgx.Row) (*AdminSavedSearch, error) {
	var s AdminSavedSearch
	var createdAt time.Time
	var lastRun *time.Time
	if err := row.Scan(&s.ID, &s.Name, &s.Query, &s.Category, &s.Description,
		&s.CreatedBy, &createdAt, &lastRun, &s.RunCount, &s.Shared); err != nil {
		return nil, err
	}
	s.CreatedAt = createdAt.Format(time.RFC3339)
	if lastRun != nil {
		v := lastRun.Format(time.RFC3339)
		s.LastRun = &v
	}
	return &s, nil
}

// List returns the caller's own searches plus everyone's shared ones.
//
// **「管理画面だから全部見せる」にはしていません。** 共有していない検索は
// 作った本人のものです。共有の意味が「一覧に出す」なら、共有していない
// ものまで出すとフラグが何も意味しません。
func (s *SavedSearchAdminStore) List(ctx context.Context, userID string) ([]AdminSavedSearch, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+savedSearchCols+`
		  FROM saved_searches s
		  LEFT JOIN users u ON u.id::text = s.user_id
		 WHERE s.user_id = $1 OR s.shared = TRUE
		 ORDER BY s.created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []AdminSavedSearch{}
	for rows.Next() {
		item, err := scanSavedSearch(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *item)
	}
	// 部分結果を完全な一覧として返さない。
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// Create stores a new saved search owned by userID.
func (s *SavedSearchAdminStore) Create(ctx context.Context, userID string, in AdminSavedSearch) (*AdminSavedSearch, error) {
	return scanSavedSearch(s.pool.QueryRow(ctx, `
		WITH ins AS (
			INSERT INTO saved_searches (user_id, name, query, page, description, shared)
			VALUES ($1, $2, $3, $4, $5, $6)
			RETURNING *
		)
		SELECT `+savedSearchCols+`
		  FROM ins s LEFT JOIN users u ON u.id::text = s.user_id`,
		userID, in.Name, in.Query, in.Category, in.Description, in.Shared))
}

// Update replaces a saved search the caller owns, reporting whether it was
// theirs to change.
//
// **他人の検索は、共有されていても書き換えられません。** 一覧に出るのと
// 直せるのは別です。0 行なら「無い」と「自分のものではない」を区別せずに
// 返します。
func (s *SavedSearchAdminStore) Update(ctx context.Context, id, userID string, in AdminSavedSearch) (*AdminSavedSearch, bool, error) {
	out, err := scanSavedSearch(s.pool.QueryRow(ctx, `
		WITH upd AS (
			UPDATE saved_searches
			   SET name = $3, query = $4, page = $5, description = $6,
			       shared = $7, updated_at = NOW()
			 WHERE id = $1::uuid AND user_id = $2
			RETURNING *
		)
		SELECT `+savedSearchCols+`
		  FROM upd s LEFT JOIN users u ON u.id::text = s.user_id`,
		id, userID, in.Name, in.Query, in.Category, in.Description, in.Shared))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return out, true, nil
}

// Delete removes a saved search the caller owns.
func (s *SavedSearchAdminStore) Delete(ctx context.Context, id, userID string) (bool, error) {
	ct, err := s.pool.Exec(ctx,
		"DELETE FROM saved_searches WHERE id = $1::uuid AND user_id = $2", id, userID)
	if err != nil {
		return false, err
	}
	return ct.RowsAffected() > 0, nil
}

// Get returns one search the caller may run (own or shared).
func (s *SavedSearchAdminStore) Get(ctx context.Context, id, userID string) (*AdminSavedSearch, bool, error) {
	out, err := scanSavedSearch(s.pool.QueryRow(ctx, `
		SELECT `+savedSearchCols+`
		  FROM saved_searches s
		  LEFT JOIN users u ON u.id::text = s.user_id
		 WHERE s.id = $1::uuid AND (s.user_id = $2 OR s.shared = TRUE)`, id, userID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return out, true, nil
}

// RecordRun bumps the run counter and stamps the time.
//
// **数え漏らしても検索結果は返します。** 実行そのものは成功しているので、
// ここの失敗で 500 にはしません（呼び出し側が握りつぶさないよう、
// エラーは返します）。
func (s *SavedSearchAdminStore) RecordRun(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx,
		"UPDATE saved_searches SET run_count = run_count + 1, last_run = NOW() WHERE id = $1::uuid", id)
	return err
}
