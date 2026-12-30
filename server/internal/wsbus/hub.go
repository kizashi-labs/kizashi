// Package wsbus provides a lightweight global WebSocket broadcast hub.
// It lives in its own package to avoid import cycles between detection and handlers.
package wsbus

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/edr-platform/server/internal/store"
)

// Message is the structure pushed to all WebSocket clients.
type Message struct {
	Type      string          `json:"type"`
	Timestamp string          `json:"timestamp"`
	Data      json.RawMessage `json:"data"`
}

// Client is a connected WebSocket consumer.
type Client interface {
	// Send queues a raw JSON frame for delivery. Non-blocking; drop on full buffer.
	Send(data []byte)
	// Role returns the authenticated role of the client (e.g. "admin", "analyst").
	Role() string
	// TenantID returns the tenant the client authenticated as. A client only
	// receives messages of its own tenant (store.SameTenant).
	TenantID() string
}

// Hub manages registered clients and broadcasts messages.
//
// ## 配信は受け手のテナントに絞る（技術見直し 2026-12-18 の B9）
//
// 以前の Broadcast は**全クライアントへ**送っていた —— /api/v1/ws に繋いだ
// 利用者は、どのテナントのものでも全テナントの new_alert を受けた。いまは
// 送る中身のテナントを tenantOf（cmd/api で store.EventTenantOf を配線）で
// 引き、同じテナントのクライアントにだけ送る。**引けなければ既定テナントに
// だけ届く**（resolver が無いときも同じ。全テナントへは開かない）。
type Hub struct {
	mu       sync.RWMutex
	clients  map[Client]struct{}
	tenantOf func(ctx context.Context, payload []byte) string
}

var global = &Hub{
	clients: make(map[Client]struct{}),
}

// Global returns the process-wide Hub singleton.
func Global() *Hub {
	return global
}

// Register adds a client to the hub.
func (h *Hub) Register(c Client) {
	h.mu.Lock()
	h.clients[c] = struct{}{}
	h.mu.Unlock()
}

// Unregister removes a client from the hub.
func (h *Hub) Unregister(c Client) {
	h.mu.Lock()
	delete(h.clients, c)
	h.mu.Unlock()
}

// SetTenantResolver sets how the hub learns the tenant of a payload
// (the JSON of the data argument of Broadcast). cmd/api wires
// store.EventTenantOf, which reads tenant_id, then agent_id, alert_id, ….
func (h *Hub) SetTenantResolver(f func(ctx context.Context, payload []byte) string) {
	h.mu.Lock()
	h.tenantOf = f
	h.mu.Unlock()
}

// ConnectedCount returns the number of active clients.
func (h *Hub) ConnectedCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.clients)
}

// Broadcast sends msgType+data to every connected client of the data's tenant.
func (h *Hub) Broadcast(msgType string, data any) {
	h.BroadcastToRole("", msgType, data)
}

// BroadcastToRole sends msgType+data only to clients of the data's tenant
// whose role matches. An empty role string targets all roles.
func (h *Hub) BroadcastToRole(role, msgType string, data any) {
	payload, err := json.Marshal(data)
	if err != nil {
		return
	}
	raw := h.frame(msgType, payload)
	if raw == nil {
		return
	}
	// 誰も繋いでいなければテナントを引かない（配信ごとに DB を引かない）。
	h.mu.RLock()
	n, tenantOf := len(h.clients), h.tenantOf
	h.mu.RUnlock()
	if n == 0 {
		return
	}
	tenant := ""
	if tenantOf != nil {
		tenant = tenantOf(context.Background(), payload)
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	for c := range h.clients {
		if !store.SameTenant(c.TenantID(), tenant) {
			continue
		}
		if role == "" || c.Role() == role {
			c.Send(raw)
		}
	}
}

func (h *Hub) frame(msgType string, payload []byte) []byte {
	msg := Message{
		Type:      msgType,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Data:      payload,
	}
	raw, err := json.Marshal(msg)
	if err != nil {
		return nil
	}
	return raw
}
