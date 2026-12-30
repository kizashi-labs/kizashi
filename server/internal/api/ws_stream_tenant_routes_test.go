package api

// /ws/agents/:id/events を**ルータごと**通して、端末とテナントで絞れていること
// （技術見直し 2026-12-18 の B9）。
//
// 以前のハブは `r.PathValue("id")` で端末 ID を読んでいた。gin は net/http の
// PathValue を埋めないので**常に空**になり、この経路は `/ws/alerts` と同じ
// 全端末・全テナントのアラートを受けていた。ハブ単体の試験では端末 ID を
// 引数で渡すので、この壊れ方は見えない —— だからルータを通す
// （[[feedback_test_fixture_must_copy_real_event]] と同じ理由）。
//
// **DB が無いと skip します。** 端末の持ち主の確認（RequireAgentInCallerTenant）が
// agents を引くため。skip は「通った」ではありません。

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/edr-platform/server/internal/api/handlers"
	"github.com/edr-platform/server/internal/notification"
	"github.com/edr-platform/server/internal/store"
)

const wsDefaultTenant = "00000000-0000-0000-0000-000000000001"

func wsStreamTestServer(t *testing.T) (*httptest.Server, *notification.WebSocketHub, *store.DB) {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping ws stream tenant test")
	}
	db, err := store.Connect(context.Background(), url)
	if err != nil {
		t.Fatalf("store.Connect: %v", err)
	}
	t.Cleanup(db.Close)

	h := fullHandlers()
	h.auth = &handlers.AuthHandler{JWTSecret: "router-itest-secret"}
	h.agents = handlers.NewAgentHandler(store.NewAgentStore(db), nil)
	hub := notification.NewWebSocketHub(nil, nil)
	s := NewServer(h, hub, store.NewAuditStore(db), db.Pool(), nil)
	srv := httptest.NewServer(s.router)
	t.Cleanup(srv.Close)
	return srv, hub, db
}

// wsSeedAgent は tenant の端末を 1 台作る（tenant が既定でなければテナントも作る）。
func wsSeedAgent(t *testing.T, db *store.DB, tenant string) string {
	t.Helper()
	ctx := context.Background()
	pool := db.Pool()
	if tenant != wsDefaultTenant {
		if _, err := pool.Exec(ctx,
			`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $3)`,
			tenant, "ws "+tenant[:8], "ws-"+tenant[:8]); err != nil {
			t.Fatalf("テナントを作れません: %v", err)
		}
		t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM tenants WHERE id = $1`, tenant) })
	}
	id := uuid.NewString()
	if _, err := pool.Exec(ctx,
		`INSERT INTO agents (id, hostname, os_type, status, source, settings, tenant_id)
		 VALUES ($1, $2, 'linux', 'online', 'agent', '{}'::jsonb, $3)`,
		id, "ws-host-"+id[:8], tenant); err != nil {
		t.Fatalf("端末を作れません: %v", err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM agents WHERE id = $1`, id) })
	return id
}

func wsGet(t *testing.T, ctx context.Context, srv *httptest.Server, path string) *http.Response {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+adminToken(t)) // 既定テナントの管理者
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	return resp
}

// nextEvent は SSE の次の data 行を返す。
func nextEvent(t *testing.T, r *bufio.Reader) map[string]any {
	t.Helper()
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("SSE を読めません: %v", err)
		}
		if data, ok := strings.CutPrefix(strings.TrimSpace(line), "data: "); ok {
			var m map[string]any
			if err := json.Unmarshal([]byte(data), &m); err != nil {
				t.Fatalf("data が JSON ではありません: %q", data)
			}
			return m
		}
	}
}

func TestAgentEventStream_OtherTenantsAgentIs404(t *testing.T) {
	srv, _, db := wsStreamTestServer(t)
	foreign := wsSeedAgent(t, db, uuid.NewString())

	resp := wsGet(t, context.Background(), srv, "/ws/agents/"+foreign+"/events")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("他テナントの端末の購読: status = %d, want 404", resp.StatusCode)
	}
}

// TestAgentEventStream_ReceivesOnlyItsAgent は、:id がハブに届いていること。
// 届いていなければ（以前の PathValue の壊れ方）、全体のアラートが流れ込み、
// その端末のイベントは届かない。
func TestAgentEventStream_ReceivesOnlyItsAgent(t *testing.T) {
	srv, hub, db := wsStreamTestServer(t)
	mine := wsSeedAgent(t, db, wsDefaultTenant)
	other := wsSeedAgent(t, db, wsDefaultTenant)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp := wsGet(t, ctx, srv, "/ws/agents/"+mine+"/events")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("自テナントの端末の購読: status = %d, want 200", resp.StatusCode)
	}
	r := bufio.NewReader(resp.Body)
	if ev := nextEvent(t, r); ev["type"] != "connected" {
		t.Fatalf("最初の event = %v, want connected", ev)
	}

	// 届いてはいけないものを先に流す。チャネルは順に届くので、もし届くなら
	// 下の probe より前に読める。
	hub.Broadcast(wsDefaultTenant, map[string]any{"type": "alert", "leak": "all-alerts"})
	hub.BroadcastToAgent(wsDefaultTenant, other, map[string]any{"type": "event", "leak": "other-agent"})
	hub.BroadcastToAgent(wsDefaultTenant, mine, map[string]any{"type": "event", "probe": mine})

	ev := nextEvent(t, r)
	if ev["probe"] != mine {
		t.Fatalf("端末 %s の購読に届いたのは %v（その端末のイベントより先に別のものが来た）", mine, ev)
	}
}
