package wsbus

import (
	"context"
	"strings"
	"testing"
)

// mockClient はテスト用の Client 実装
type mockClient struct {
	role     string
	tenant   string // 空は既定テナント（store.SameTenant の読み）
	received [][]byte
}

func (m *mockClient) Send(data []byte) {
	m.received = append(m.received, data)
}

func (m *mockClient) Role() string {
	return m.role
}

func (m *mockClient) TenantID() string {
	return m.tenant
}

// newTestHub は各テスト用の独立した Hub を返す
func newTestHub() *Hub {
	return &Hub{clients: make(map[Client]struct{})}
}

// ─── Global ───────────────────────────────────────────────────────────────────

func TestGlobal_NotNil(t *testing.T) {
	if Global() == nil {
		t.Fatal("Global() は nil を返すべきではありません")
	}
}

func TestGlobal_Singleton(t *testing.T) {
	g1, g2 := Global(), Global()
	if g1 != g2 {
		t.Error("Global() は同じインスタンスを返すべきです")
	}
}

// ─── Register / Unregister ────────────────────────────────────────────────────

func TestRegister_IncreasesCount(t *testing.T) {
	h := newTestHub()
	c := &mockClient{role: "admin"}
	h.Register(c)
	if h.ConnectedCount() != 1 {
		t.Errorf("Register 後: ConnectedCount got %d, want 1", h.ConnectedCount())
	}
}

func TestUnregister_DecreasesCount(t *testing.T) {
	h := newTestHub()
	c := &mockClient{role: "admin"}
	h.Register(c)
	h.Unregister(c)
	if h.ConnectedCount() != 0 {
		t.Errorf("Unregister 後: ConnectedCount got %d, want 0", h.ConnectedCount())
	}
}

func TestRegister_MultipleClients(t *testing.T) {
	h := newTestHub()
	h.Register(&mockClient{role: "admin"})
	h.Register(&mockClient{role: "analyst"})
	h.Register(&mockClient{role: "viewer"})
	if h.ConnectedCount() != 3 {
		t.Errorf("3 クライアント登録: got %d, want 3", h.ConnectedCount())
	}
}

func TestUnregister_NonExistentClient_NoError(t *testing.T) {
	h := newTestHub()
	c := &mockClient{}
	// 未登録クライアントの Unregister は panic しない
	h.Unregister(c)
}

// ─── ConnectedCount ───────────────────────────────────────────────────────────

func TestConnectedCount_Empty_ReturnsZero(t *testing.T) {
	h := newTestHub()
	if h.ConnectedCount() != 0 {
		t.Errorf("空 Hub: ConnectedCount got %d, want 0", h.ConnectedCount())
	}
}

// ─── Broadcast ────────────────────────────────────────────────────────────────

func TestBroadcast_SendsToAllClients(t *testing.T) {
	h := newTestHub()
	c1 := &mockClient{role: "admin"}
	c2 := &mockClient{role: "analyst"}
	h.Register(c1)
	h.Register(c2)
	h.Broadcast("alert", map[string]string{"id": "123"})
	if len(c1.received) != 1 {
		t.Errorf("c1 受信数: got %d, want 1", len(c1.received))
	}
	if len(c2.received) != 1 {
		t.Errorf("c2 受信数: got %d, want 1", len(c2.received))
	}
}

func TestBroadcast_NoClients_NoPanic(t *testing.T) {
	h := newTestHub()
	h.Broadcast("alert", map[string]string{"id": "123"})
}

// ─── BroadcastToRole ─────────────────────────────────────────────────────────

func TestBroadcastToRole_SendsOnlyToRole(t *testing.T) {
	h := newTestHub()
	admin := &mockClient{role: "admin"}
	analyst := &mockClient{role: "analyst"}
	h.Register(admin)
	h.Register(analyst)
	h.BroadcastToRole("admin", "alert", map[string]string{"id": "456"})
	if len(admin.received) != 1 {
		t.Errorf("admin 受信数: got %d, want 1", len(admin.received))
	}
	if len(analyst.received) != 0 {
		t.Errorf("analyst は受信しないべき: got %d", len(analyst.received))
	}
}

func TestBroadcastToRole_EmptyRole_SendsToAll(t *testing.T) {
	h := newTestHub()
	c1 := &mockClient{role: "admin"}
	c2 := &mockClient{role: "viewer"}
	h.Register(c1)
	h.Register(c2)
	h.BroadcastToRole("", "event", "data")
	if len(c1.received) != 1 {
		t.Errorf("c1 受信数 (空 role): got %d, want 1", len(c1.received))
	}
	if len(c2.received) != 1 {
		t.Errorf("c2 受信数 (空 role): got %d, want 1", len(c2.received))
	}
}

// ─── frame ────────────────────────────────────────────────────────────────────

func TestBroadcast_InvalidData_SendsNothing(t *testing.T) {
	h := newTestHub()
	c := &mockClient{role: "admin"}
	h.Register(c)
	// chan は json.Marshal できないので送らない
	h.Broadcast("type", make(chan int))
	if len(c.received) != 0 {
		t.Errorf("JSON にできない値が %d 件送られました", len(c.received))
	}
}

func TestFrame_ValidData_ReturnsJSON(t *testing.T) {
	h := newTestHub()
	result := h.frame("alert", []byte(`{"id":"1"}`))
	if result == nil {
		t.Fatal("frame (有効データ): nil を返すべきではありません")
	}
	if len(result) == 0 {
		t.Error("frame: 空のバイト列が返されました")
	}
}

// ─── テナント（技術見直し 2026-12-18 の B9）────────────────────────────────────
//
// 以前の Broadcast は全クライアントへ送っていた —— /api/v1/ws に繋いだ利用者は
// 全テナントの new_alert を受けた。

const (
	busTenantA = "aaaaaaaa-0000-0000-0000-00000000000a"
	busTenantB = "bbbbbbbb-0000-0000-0000-00000000000b"
)

func TestBroadcast_OnlyReachesThePayloadsTenant(t *testing.T) {
	h := newTestHub()
	h.SetTenantResolver(func(_ context.Context, payload []byte) string {
		if strings.Contains(string(payload), `"agent_id":"agent-of-A"`) {
			return busTenantA
		}
		return ""
	})
	a := &mockClient{role: "analyst", tenant: busTenantA}
	b := &mockClient{role: "analyst", tenant: busTenantB}
	def := &mockClient{role: "analyst"} // 既定テナント
	for _, c := range []*mockClient{a, b, def} {
		h.Register(c)
	}

	h.Broadcast("new_alert", map[string]string{"id": "x", "agent_id": "agent-of-A"})
	if len(a.received) != 1 || len(b.received) != 0 || len(def.received) != 0 {
		t.Fatalf("テナント A のアラートの宛先: A=%d B=%d 既定=%d, want 1/0/0",
			len(a.received), len(b.received), len(def.received))
	}

	// 引けないものは既定テナントにだけ届く（全テナントへは開かない）。
	h.Broadcast("new_alert", map[string]string{"id": "y", "agent_id": "unknown"})
	if len(a.received) != 1 || len(b.received) != 0 || len(def.received) != 1 {
		t.Fatalf("テナント不明のアラートの宛先: A=%d B=%d 既定=%d, want 1/0/1",
			len(a.received), len(b.received), len(def.received))
	}
}

func TestBroadcastToRole_AlsoFiltersByTenant(t *testing.T) {
	h := newTestHub()
	h.SetTenantResolver(func(context.Context, []byte) string { return busTenantA })
	a := &mockClient{role: "admin", tenant: busTenantA}
	b := &mockClient{role: "admin", tenant: busTenantB}
	h.Register(a)
	h.Register(b)

	h.BroadcastToRole("admin", "notice", map[string]string{"k": "v"})
	if len(a.received) != 1 || len(b.received) != 0 {
		t.Fatalf("A=%d B=%d, want 1/0", len(a.received), len(b.received))
	}
}
