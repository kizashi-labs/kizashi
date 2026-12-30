package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/store"
)

// 一度も提示されていない秘密値は、時間が経てば発行し直されること。
// 一度でも提示された秘密値は、決して入れ替えないこと。
//
// 2026-10-06、1.4.21 のときに発行され捨てられた秘密値のせいで、1.4.25 に
// 上がった Windows 2 台が二度と秘密値を受け取れなかった（IssueAgentRESTTokenIfAbsent
// は「NULL の行」にしか発行しない）。
func TestAgentStore_RESTTokenReissueUnlessUsed(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentStore(db)
	ctx := context.Background()

	id := uuidNewStr()
	t.Cleanup(func() { _, _ = db.Pool().Exec(ctx, "DELETE FROM agents WHERE id=$1", id) })
	if _, err := db.Pool().Exec(ctx, `
		INSERT INTO agents (id, hostname, os_type, status, enrolled_at, updated_at)
		VALUES ($1::uuid, 'token-reissue', 'windows', 'online', NOW(), NOW())`, id,
	); err != nil {
		t.Fatalf("seed: %v", err)
	}
	backdate := func(d time.Duration) {
		t.Helper()
		if _, err := db.Pool().Exec(ctx,
			`UPDATE agents SET rest_token_issued_at = NOW() - make_interval(secs => $2) WHERE id=$1::uuid`,
			id, d.Seconds()); err != nil {
			t.Fatalf("backdate: %v", err)
		}
	}

	// 1. 秘密値が無ければ発行する。
	first, err := s.IssueAgentRESTTokenUnlessUsed(ctx, id, time.Hour)
	if err != nil || first == "" {
		t.Fatalf("初回の発行: %q %v", first, err)
	}

	// 2. 発行したばかりなら、未提示でも入れ替えない（初回提示までの窓を守る）。
	if again, err := s.IssueAgentRESTTokenUnlessUsed(ctx, id, time.Hour); err != nil || again != "" {
		t.Fatalf("発行直後に入れ替えた: %q %v", again, err)
	}

	// 3. 未提示のまま時間が経てば、発行し直す。古い値は効かなくなる。
	backdate(2 * time.Hour)
	second, err := s.IssueAgentRESTTokenUnlessUsed(ctx, id, time.Hour)
	if err != nil || second == "" || second == first {
		t.Fatalf("未提示の秘密値を発行し直さない: %q %v。"+
			"**受け取れない版のときに捨てた秘密値が残り、上がった端末が二度と受け取れません**", second, err)
	}
	st, _, _ := tokenState(t, s, ctx, id)
	if !st.Matches(second) || st.Matches(first) {
		t.Fatal("発行し直した秘密値に入れ替わっていない")
	}

	// 4. 一度でも提示されたら、どれだけ経っても入れ替えない。
	if err := s.MarkAgentRESTTokenUsed(ctx, id); err != nil {
		t.Fatalf("MarkAgentRESTTokenUsed: %v", err)
	}
	backdate(48 * time.Hour)
	if third, err := s.IssueAgentRESTTokenUnlessUsed(ctx, id, time.Hour); err != nil || third != "" {
		t.Fatalf("使われている秘密値を入れ替えた: %q %v。"+
			"**未認証の呼び出しが、正規の端末の秘密値を奪えます**", third, err)
	}
	st, _, _ = tokenState(t, s, ctx, id)
	if !st.Matches(second) {
		t.Fatal("使われている秘密値が効かなくなった")
	}
}
