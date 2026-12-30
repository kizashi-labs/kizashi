package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/store"
)

// 窓の数え方が、作成経路の都合に左右されないこと。
//
// **この検査は DB が無いと skip します**（この repo には「DB 無しで skip して
// ok を返す検査群」という既知の落とし穴があり、ここもその一員です）。
// CI の Server Tests は DB 付きで回るので、そこが本番の判定です。
//
// 測るもの:
//  1. 窓の中に入れた行を深刻度ごとに数える
//  2. **created_at を過去にしても数える** —— Wazuh 取り込みは payload の
//     時刻を created_at に入れるので、created_at で数えると溜まっていた
//     アラートが永久に漏れる
//  3. **まだコミットしていない行は数えない。コミットしたら次の回で数える**
//     —— 時刻のカーソルを進める作りだと、この行を永久に落とす
func TestCountCreatedRecentlyIgnoresCallerSuppliedTime(t *testing.T) {
	db := covTestDB(t)
	ctx := context.Background()
	s := store.NewAlertStore(db)

	const window = time.Minute
	base, err := s.CountCreatedRecently(ctx, window)
	if err != nil {
		t.Fatalf("count(base): %v", err)
	}

	// created_at を 30 日前にして入れる。ingested_at は DB が今の時刻を入れる。
	var id string
	err = db.Pool().QueryRow(ctx, `
		INSERT INTO alerts (title, description, severity, status, source, created_at)
		VALUES ('ingested-at test', '', 9, 'open', 'test', now() - interval '30 days')
		RETURNING id`).Scan(&id)
	if err != nil {
		t.Fatalf("insert: %v", err)
	}
	t.Cleanup(func() {
		_, _ = db.Pool().Exec(context.Background(), `DELETE FROM alerts WHERE id = $1`, id)
	})

	got, err := s.CountCreatedRecently(ctx, window)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if got[9]-base[9] != 1 {
		t.Errorf("created_at が過去の行を数えられていない（%d → %d）。"+
			"**Wazuh の取り込みは payload の時刻を created_at に入れるので、"+
			"created_at で数えると溜まっていた分が永久に漏れる**", base[9], got[9])
	}
}

// まだコミットしていない行は数えず、コミットしたら次の回で入ること。
func TestCountCreatedRecentlyWaitsForCommit(t *testing.T) {
	db := covTestDB(t)
	ctx := context.Background()
	s := store.NewAlertStore(db)

	const window = time.Minute
	base, err := s.CountCreatedRecently(ctx, window)
	if err != nil {
		t.Fatalf("count(base): %v", err)
	}

	tx, err := db.Pool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	var id string
	if err := tx.QueryRow(ctx, `
		INSERT INTO alerts (title, description, severity, status, source)
		VALUES ('held tx test', '', 7, 'open', 'test')
		RETURNING id`).Scan(&id); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("insert in tx: %v", err)
	}

	// コミット前。別の接続からは見えない。
	during, err := s.CountCreatedRecently(ctx, window)
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("count(during): %v", err)
	}
	if during[7] != base[7] {
		_ = tx.Rollback(ctx)
		t.Fatalf("コミット前の行が見えている（%d → %d）。検査の前提が崩れている", base[7], during[7])
	}

	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}
	t.Cleanup(func() {
		_, _ = db.Pool().Exec(context.Background(), `DELETE FROM alerts WHERE id = $1`, id)
	})

	after, err := s.CountCreatedRecently(ctx, window)
	if err != nil {
		t.Fatalf("count(after): %v", err)
	}
	if after[7]-base[7] != 1 {
		t.Errorf("コミット後に数えられていない（%d → %d）。"+
			"**時刻のカーソルを進める作りだと、この行を永久に落とす**", base[7], after[7])
	}
}
