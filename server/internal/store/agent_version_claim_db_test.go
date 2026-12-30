package store_test

import (
	"context"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/store"
)

// 未検証の申告が、実スキーマで「記録はされるが信用されない」ことを確かめる
// （migration 519）。
//
// #1430 で未認証のハートビートが申告した身元を捨てるようにした結果、
// **画面の版が実体と食い違ったまま誰にも分からなくなった**（2026-10-06、
// WIN-ENDPOINT-01 は 1.4.25 を稼働しているのに画面は 1.4.21）。
// 捨てるのをやめ、信用しないまま記録して測れるようにしたのがこの列。
func TestAgentStore_ClaimedVersionIsRecordedButNotTrusted(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentStore(db)
	ctx := context.Background()

	id := uuidNewStr()
	t.Cleanup(func() { _, _ = db.Pool().Exec(ctx, "DELETE FROM agents WHERE id=$1", id) })
	if _, err := db.Pool().Exec(ctx, `
		INSERT INTO agents (id, hostname, os_type, status, agent_version, enrolled_at, updated_at)
		VALUES ($1::uuid, 'claimed-version-test', 'windows', 'online', '1.4.21', NOW(), NOW())`, id,
	); err != nil {
		t.Fatalf("seed: %v", err)
	}

	base, err := s.CountUnverifiedVersionClaims(ctx)
	if err != nil {
		t.Fatalf("count(初期): %v", err)
	}

	// 1. 申告を記録しても agent_version は動かない。
	if err := s.RecordClaimedAgentVersion(ctx, id, "1.4.25"); err != nil {
		t.Fatalf("record: %v", err)
	}
	var stored, claimed string
	if err := db.Pool().QueryRow(ctx,
		`SELECT agent_version, claimed_agent_version FROM agents WHERE id=$1::uuid`, id,
	).Scan(&stored, &claimed); err != nil {
		t.Fatalf("読み戻し: %v", err)
	}
	if stored != "1.4.21" {
		t.Errorf("agent_version が %q になりました。**未認証の申告で書き換えてはいけません**", stored)
	}
	if claimed != "1.4.25" {
		t.Errorf("claimed_agent_version = %q, want 1.4.25（記録はする）", claimed)
	}

	// 2. 食い違いとして数えられる。
	n, err := s.CountUnverifiedVersionClaims(ctx)
	if err != nil {
		t.Fatalf("count(申告後): %v", err)
	}
	if n != base+1 {
		t.Errorf("食い違いの台数 = %d, want %d。**これが 0 だと画面が古いことに誰も気づけません**", n, base+1)
	}

	// 3. 認証済みの経路で版が揃ったら、食い違いは消える。
	if err := s.UpdateLastSeen(ctx, id, "claimed-version-test", nil, "1.4.25", "", "windows"); err != nil {
		t.Fatalf("UpdateLastSeen: %v", err)
	}
	n, err = s.CountUnverifiedVersionClaims(ctx)
	if err != nil {
		t.Fatalf("count(揃った後): %v", err)
	}
	if n != base {
		t.Errorf("版が揃ったのに食い違いが %d 件あります（want %d）。"+
			"**揃ったあとも鳴り続ける系列は、直したことが分からなくなります**", n, base)
	}

	// 4. 未認証の相手が任意長の文字列を置けないこと。
	long := strings.Repeat("A", store.MaxClaimedVersionLen*4)
	if err := s.RecordClaimedAgentVersion(ctx, id, long); err != nil {
		t.Fatalf("record(長い値): %v", err)
	}
	if err := db.Pool().QueryRow(ctx,
		`SELECT claimed_agent_version FROM agents WHERE id=$1::uuid`, id).Scan(&claimed); err != nil {
		t.Fatalf("読み戻し(長い値): %v", err)
	}
	if len(claimed) > store.MaxClaimedVersionLen {
		t.Errorf("申告が %d 文字で保存されました（上限 %d）。"+
			"**申告は未認証の相手から来ます**", len(claimed), store.MaxClaimedVersionLen)
	}

	// 5. 空の申告は何も書かない（毎 30 秒の UPDATE を増やさない）。
	before := claimed
	if err := s.RecordClaimedAgentVersion(ctx, id, "   "); err != nil {
		t.Fatalf("record(空): %v", err)
	}
	if err := db.Pool().QueryRow(ctx,
		`SELECT claimed_agent_version FROM agents WHERE id=$1::uuid`, id).Scan(&claimed); err != nil {
		t.Fatalf("読み戻し(空): %v", err)
	}
	if claimed != before {
		t.Errorf("空の申告で %q から %q に変わりました。空は何も書かないでください", before, claimed)
	}
}
