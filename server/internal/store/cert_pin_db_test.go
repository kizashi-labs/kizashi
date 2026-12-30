package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/store"
)

// 接続時の照合は SQL に乗っている（CASE 式と条件付き UPDATE の RowsAffected）。
// 実スキーマで動かさないと、式の意味が変わっても気づけない。
func TestAgentStore_CertPinLifecycle(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentStore(db)
	ctx := context.Background()

	id := uuidNewStr()
	t.Cleanup(func() { _, _ = db.Pool().Exec(ctx, "DELETE FROM agents WHERE id=$1", id) })

	notAfter := time.Now().Add(365 * 24 * time.Hour).Truncate(time.Second)
	if _, err := db.Pool().Exec(ctx, `
		INSERT INTO agents (id, hostname, os_type, status, enrolled_at, updated_at, cert_not_after)
		VALUES ($1::uuid, 'pin-lifecycle', 'linux', 'online', NOW(), NOW(), $2)`,
		id, notAfter,
	); err != nil {
		t.Fatalf("seed: %v", err)
	}

	// 1. 記録がまだ無い。期限だけが読める。
	pin, found, err := s.AgentCertPins(ctx, id)
	if err != nil || !found {
		t.Fatalf("AgentCertPins: found=%v err=%v", found, err)
	}
	if pin.Current != "" || pin.Previous != "" {
		t.Errorf("記録が無い行で指紋が返った: %+v", pin)
	}
	if pin.NotAfter == nil || pin.NotAfter.UTC().Unix() != notAfter.UTC().Unix() {
		t.Fatalf("cert_not_after が読めていない: %v, want %v", pin.NotAfter, notAfter)
	}

	// 2. 初回の記録。記録が無いときだけ通る。
	if ok, err := s.PinAgentCertKey(ctx, id, "key-a"); err != nil || !ok {
		t.Fatalf("PinAgentCertKey（記録なし）: ok=%v err=%v, want true", ok, err)
	}
	// **既にある指紋は上書きしない。** ここが通ってしまうと、繋いできた証明書が
	// そのまま記録される「先に繋いだ者勝ち」に退化する。
	if ok, err := s.PinAgentCertKey(ctx, id, "key-b"); err != nil || ok {
		t.Fatalf("PinAgentCertKey（記録あり）: ok=%v err=%v, want false", ok, err)
	}
	if pin, _, _ = s.AgentCertPins(ctx, id); pin.Current != "key-a" {
		t.Fatalf("記録済みの指紋が上書きされた: %q", pin.Current)
	}

	// 3. 更新で鍵が変わると、前の鍵が prev に寄る。
	if err := s.RecordCertKey(ctx, id, "key-c"); err != nil {
		t.Fatalf("RecordCertKey: %v", err)
	}
	pin, _, err = s.AgentCertPins(ctx, id)
	if err != nil {
		t.Fatalf("AgentCertPins: %v", err)
	}
	if pin.Current != "key-c" || pin.Previous != "key-a" {
		t.Fatalf("更新後: current=%q prev=%q, want key-c / key-a", pin.Current, pin.Previous)
	}

	// 4. **同じ鍵での再記録は prev を動かさない。** 更新の応答が二度届いたときに、
	//    まだ有効な前の鍵を自分自身で上書きして失わないため。
	if err := s.RecordCertKey(ctx, id, "key-c"); err != nil {
		t.Fatalf("RecordCertKey（同じ鍵）: %v", err)
	}
	if pin, _, _ = s.AgentCertPins(ctx, id); pin.Previous != "key-a" {
		t.Fatalf("同じ鍵での再記録が prev を壊した: prev=%q, want key-a", pin.Previous)
	}

	// 5. 新しい鍵で繋がったら prev を落とす。落ちたあとは古い証明書は通らない。
	if err := s.ClearPrevCertKey(ctx, id); err != nil {
		t.Fatalf("ClearPrevCertKey: %v", err)
	}
	if pin, _, _ = s.AgentCertPins(ctx, id); pin.Previous != "" || pin.Current != "key-c" {
		t.Fatalf("prev を落としたあと: current=%q prev=%q", pin.Current, pin.Previous)
	}
	// 二度呼んでも壊れない（WHERE prev IS NOT NULL で 0 行）。
	if err := s.ClearPrevCertKey(ctx, id); err != nil {
		t.Fatalf("ClearPrevCertKey（2 回目）: %v", err)
	}

	// 6. 行が無ければ found=false。エラーではない。
	if _, found, err := s.AgentCertPins(ctx, uuidNewStr()); err != nil || found {
		t.Errorf("存在しない行: found=%v err=%v, want false/nil", found, err)
	}

	// 7. 空の指紋は記録させない（列に空文字が入ると照合が壊れる）。
	if _, err := s.PinAgentCertKey(ctx, id, ""); err == nil {
		t.Error("空の指紋を受け付けた")
	}
}
