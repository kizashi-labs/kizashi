package store_test

import (
	"context"
	"testing"

	"github.com/edr-platform/server/internal/store"
)

// 「発行した」と「一度でも使えた」を実スキーマで区別できること（migration 518）。
//
// 強制するかどうかの判定がこの 1 列に乗っているので、列の読み書きが外れると
// 2026-10-05 の締め出し（発行済み・未提示の端末が永久に 401）が戻る。
func TestAgentStore_RESTTokenUsedMarker(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentStore(db)
	ctx := context.Background()

	id := uuidNewStr()
	t.Cleanup(func() { _, _ = db.Pool().Exec(ctx, "DELETE FROM agents WHERE id=$1", id) })
	if _, err := db.Pool().Exec(ctx, `
		INSERT INTO agents (id, hostname, os_type, status, enrolled_at, updated_at)
		VALUES ($1::uuid, 'token-used-marker', 'windows', 'online', NOW(), NOW())`, id,
	); err != nil {
		t.Fatalf("seed: %v", err)
	}

	// 1. 行はあるが秘密値は無い。
	st, err := s.AgentRESTTokenState(ctx, id)
	if err != nil {
		t.Fatalf("AgentRESTTokenState: %v", err)
	}
	if !st.Exists || st.HasToken || st.TokenUsed {
		t.Fatalf("秘密値なしの行: %+v", st)
	}

	// 2. 発行する。**発行しただけでは「使えた」にならない。**
	token, err := s.IssueAgentRESTTokenIfAbsent(ctx, id)
	if err != nil || token == "" {
		t.Fatalf("IssueAgentRESTTokenIfAbsent: token=%q err=%v", token, err)
	}
	st, _, _ = tokenState(t, s, ctx, id)
	if !st.HasToken {
		t.Fatal("発行したのに HasToken が偽")
	}
	if st.TokenUsed {
		t.Fatal("発行しただけで TokenUsed が真になっている。" +
			"これが真だと、受け取れない版の端末を 401 で固定する")
	}
	if !st.Matches(token) {
		t.Fatal("発行した秘密値が照合できない")
	}

	// 3. 初回提示を記録すると、以後は「使えた」側になる。
	if err := s.MarkAgentRESTTokenUsed(ctx, id); err != nil {
		t.Fatalf("MarkAgentRESTTokenUsed: %v", err)
	}
	st, _, _ = tokenState(t, s, ctx, id)
	if !st.TokenUsed {
		t.Fatal("記録したのに TokenUsed が偽")
	}

	// 4. 二度目は時刻を動かさない（ハートビートごとに書き換えない）。
	var first, second string
	if err := db.Pool().QueryRow(ctx,
		`SELECT rest_token_used_at::text FROM agents WHERE id=$1::uuid`, id).Scan(&first); err != nil {
		t.Fatalf("read used_at: %v", err)
	}
	if err := s.MarkAgentRESTTokenUsed(ctx, id); err != nil {
		t.Fatalf("MarkAgentRESTTokenUsed（2 回目）: %v", err)
	}
	if err := db.Pool().QueryRow(ctx,
		`SELECT rest_token_used_at::text FROM agents WHERE id=$1::uuid`, id).Scan(&second); err != nil {
		t.Fatalf("read used_at: %v", err)
	}
	if first != second {
		t.Errorf("2 回目の記録で時刻が動いた: %q → %q", first, second)
	}

	// 5. 鍵を入れ替えたら「使えた」は引き継がない —— 新しい秘密値を提示できる
	//    とは限らないので、引き継ぐと入れ替えた瞬間に締め出しが起きる。
	rotated, err := s.RotateAgentRESTToken(ctx, id)
	if err != nil || rotated == "" {
		t.Fatalf("RotateAgentRESTToken: %v", err)
	}
	st, _, _ = tokenState(t, s, ctx, id)
	if st.TokenUsed {
		t.Error("入れ替え後も TokenUsed が真。新しい秘密値を提示できる保証は無いので、" +
			"ここは偽に戻すべき（入れ替えで締め出しが起きる）")
	}

	// 6. 行が無ければ Exists=false。エラーではない。
	if st, err := s.AgentRESTTokenState(ctx, uuidNewStr()); err != nil || st.Exists {
		t.Errorf("存在しない行: %+v err=%v", st, err)
	}
}

func tokenState(t *testing.T, s *store.AgentStore, ctx context.Context, id string) (store.AgentTokenState, bool, error) {
	t.Helper()
	st, err := s.AgentRESTTokenState(ctx, id)
	if err != nil {
		t.Fatalf("AgentRESTTokenState: %v", err)
	}
	return st, st.Exists, nil
}
