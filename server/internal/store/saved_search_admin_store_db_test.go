package store_test

import (
	"context"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/store"
)

// 管理画面の保存済み検索を、**実際の DB で**確かめます。
//
// 見るのは「経路が在るか」ではなく、
//   - 入れた値がそのまま出るか（`category` は `page` 列に入ること）
//   - **他人の検索を書き換えたり消したりできないこと**
//   - 共有したものが相手の一覧に出ること
//   - 実行が件数と**数えた範囲**を返すこと
//
// `TEST_DATABASE_URL` が無ければ skip します —— **skip は緑ではありません。**

func savedSearchPool(t *testing.T) *pgxpool.Pool {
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
	if _, err := pool.Exec(context.Background(), "TRUNCATE saved_searches CASCADE"); err != nil {
		t.Fatalf("truncate（migration 251 と 472 が当たっていますか）: %v", err)
	}
	return pool
}

const (
	userA = "11111111-1111-1111-1111-111111111111"
	userB = "22222222-2222-2222-2222-222222222222"
)

func TestSavedSearchRoundTripsAndCategoryIsThePageColumn(t *testing.T) {
	ctx := context.Background()
	pool := savedSearchPool(t)
	s := store.NewSavedSearchAdminStore(pool)

	in := store.AdminSavedSearch{
		Name: "深夜の PowerShell", Query: "powershell", Category: "events",
		Description: "業務時間外の実行を拾う", Shared: false,
	}
	created, err := s.Create(ctx, userA, in)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if created.Name != in.Name || created.Query != in.Query ||
		created.Category != in.Category || created.Description != in.Description {
		t.Errorf("入れた値と違うものが返りました: %+v", created)
	}
	if created.RunCount != 0 || created.LastRun != nil {
		t.Errorf("作った直後に実行済みになっています: run_count=%d last_run=%v",
			created.RunCount, created.LastRun)
	}

	// **`category` は `page` 列に入っていること。** 列を増やしていないので、
	// ここがずれると `/search/saved` 側と食い違います。
	var page string
	if err := pool.QueryRow(ctx,
		"SELECT page FROM saved_searches WHERE id = $1::uuid", created.ID).Scan(&page); err != nil {
		t.Fatalf("page: %v", err)
	}
	if page != "events" {
		t.Errorf("page が %q です。category は page 列に入る約束です", page)
	}
}

// **他人の検索は、共有されていても書き換えられないこと。**
// 一覧に出るのと直せるのは別です。
func TestSharedSearchesAreVisibleButNotEditableByOthers(t *testing.T) {
	ctx := context.Background()
	s := store.NewSavedSearchAdminStore(savedSearchPool(t))

	shared, err := s.Create(ctx, userA, store.AdminSavedSearch{
		Name: "共有する検索", Query: "mimikatz", Category: "alerts", Shared: true,
	})
	if err != nil {
		t.Fatalf("create shared: %v", err)
	}
	priv, err := s.Create(ctx, userA, store.AdminSavedSearch{
		Name: "共有しない検索", Query: "secret", Category: "alerts", Shared: false,
	})
	if err != nil {
		t.Fatalf("create private: %v", err)
	}

	// B の一覧には共有したものだけが出ること。
	list, err := s.List(ctx, userB)
	if err != nil {
		t.Fatalf("list B: %v", err)
	}
	if len(list) != 1 || list[0].ID != shared.ID {
		t.Errorf("B の一覧が %+v です。共有したものだけが出る約束です", list)
	}

	// B は共有されたものも書き換えられないこと。
	if _, found, err := s.Update(ctx, shared.ID, userB, store.AdminSavedSearch{
		Name: "乗っ取り", Query: "x", Category: "alerts",
	}); err != nil || found {
		t.Errorf("B が A の検索を書き換えられました: found=%v err=%v", found, err)
	}
	if found, err := s.Delete(ctx, shared.ID, userB); err != nil || found {
		t.Errorf("B が A の検索を削除できました: found=%v err=%v", found, err)
	}
	// 共有していないものは、B からは存在しないこと。
	if _, found, err := s.Get(ctx, priv.ID, userB); err != nil || found {
		t.Errorf("共有していない検索が B から見えます: found=%v err=%v", found, err)
	}

	// A 本人は書き換えられること（弾きすぎていないか）。
	if _, found, err := s.Update(ctx, shared.ID, userA, store.AdminSavedSearch{
		Name: "名前を変えた", Query: "mimikatz", Category: "alerts", Shared: true,
	}); err != nil || !found {
		t.Errorf("持ち主が自分の検索を書き換えられません: found=%v err=%v", found, err)
	}
}

// 実行が件数と**数えた範囲**を返すこと。
func TestRunReportsWhatItCounted(t *testing.T) {
	ctx := context.Background()
	s := store.NewSavedSearchAdminStore(savedSearchPool(t))

	se, err := s.Create(ctx, userA, store.AdminSavedSearch{
		Name: "エンドポイント検索", Query: "zzz-該当しない-zzz", Category: "endpoints",
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	res, err := s.RunSavedSearch(ctx, *se)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.SearchID != se.ID {
		t.Errorf("search_id が違います: %q", res.SearchID)
	}
	// **範囲を名乗ること。** 画面は数字を「マッチした件数」とだけ書くので、
	// 何を数えたかが空だと全期間・全種別と読まれます。
	if res.Scope == "" {
		t.Error("scope が空です。**何を数えたのか画面に出せません**")
	}
	if res.Capped {
		t.Error("該当 0 件のはずが capped になっています")
	}
	if res.ExecutedAt == "" {
		t.Error("executed_at が空です")
	}

	// 実行を記録すると run_count が伸びること。
	if err := s.RecordRun(ctx, se.ID); err != nil {
		t.Fatalf("record: %v", err)
	}
	got, found, err := s.Get(ctx, se.ID, userA)
	if err != nil || !found {
		t.Fatalf("get: found=%v err=%v", found, err)
	}
	if got.RunCount != 1 || got.LastRun == nil {
		t.Errorf("実行が記録されていません: run_count=%d last_run=%v", got.RunCount, got.LastRun)
	}
}

// 4 種別すべてが実行できること。**1 つでも SQL が壊れていると、その種別を
// 選んだ人にだけ 500 が出ます。**
func TestEveryCategoryCanRun(t *testing.T) {
	ctx := context.Background()
	s := store.NewSavedSearchAdminStore(savedSearchPool(t))

	for _, cat := range []string{"alerts", "events", "endpoints", "network"} {
		se, err := s.Create(ctx, userA, store.AdminSavedSearch{
			Name: cat, Query: "zzz-該当しない-zzz", Category: cat,
		})
		if err != nil {
			t.Fatalf("create %s: %v", cat, err)
		}
		res, err := s.RunSavedSearch(ctx, *se)
		if err != nil {
			t.Errorf("%s の実行が失敗しました: %v", cat, err)
			continue
		}
		if res.Scope == "" {
			t.Errorf("%s の scope が空です", cat)
		}
	}
}
