package store_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/edr-platform/server/internal/store"
)

// 退役は 2 度呼んでも成功すること。**存在しない端末だけが 404 である。**
//
// 旧実装は更新行数だけを見ていたので、`WHERE id = $1 AND status != 'deleted'`
// が 0 行になる 2 つの理由 —— 行が無い／すでに退役済み —— が同じ答えに
// なっていた。一覧の削除ボタンを 2 度押すと、実在して履歴も残っている端末に
// 「エージェントが見つかりません」が返る。画面からは消えているので、
// 運用者が確かめる先が無い。
//
// TEST_DATABASE_URL が無ければ skip する。**skip は「通った」ではない。**
func TestRetireAgentIsIdempotent(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentStore(db)
	ctx := context.Background()

	id := uuid.NewString()
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO agents (id, hostname, os_type, status) VALUES ($1, $2, 'linux', 'online')`,
		id, "retire-"+id[:8]); err != nil {
		t.Fatalf("前提が作れません: %v", err)
	}
	t.Cleanup(func() {
		_, _ = db.Pool().Exec(context.Background(), `DELETE FROM agents WHERE id = $1`, id)
	})

	if err := s.RetireAgent(ctx, id); err != nil {
		t.Fatalf("1 度目の退役が失敗しました: %v", err)
	}

	// 前提: 印が実際に付いていること。ここが付いていないと、下の 2 度目は
	// 「まだ生きている端末をもう一度退役させた」だけになり、何も確かめない。
	var status string
	if err := db.Pool().QueryRow(ctx, `SELECT status FROM agents WHERE id = $1`, id).
		Scan(&status); err != nil {
		t.Fatalf("状態を読めません: %v", err)
	}
	if status != "deleted" {
		t.Fatalf("premise broken: 退役後の status が %q です（'deleted' のはず）", status)
	}

	if err := s.RetireAgent(ctx, id); err != nil {
		t.Fatalf("2 度目の退役が失敗しました: %v —— "+
			"実在する端末に 404 が返ります（削除ボタンの二度押しがこれ）", err)
	}

	// 行が本当に無いときだけ ErrNotFound。ここが nil になると、綴りを
	// 間違えた ID にも 200 を返すことになる。
	if err := s.RetireAgent(ctx, uuid.NewString()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("存在しない端末に ErrNotFound が返りません: %v", err)
	}
}
