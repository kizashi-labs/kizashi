package notification

// SSE ハブがテナントと端末で配信を絞ること（技術見直し 2026-12-18 の B9）。
//
// 以前は 4 本の SSE がテナントを見ずに全接続へ流し、/ws/agents/:id/events は
// gin の下で r.PathValue("id") が常に空なので、全端末・全テナントのアラートを
// 受けていた。ここでは NATS の購読と同じ道（relay*）を通して確かめる。

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/store"
)

const (
	wsTenantA = "aaaaaaaa-0000-0000-0000-00000000000a"
	wsTenantB = "bbbbbbbb-0000-0000-0000-00000000000b"
)

// fakeTenantOf は store.EventTenantOf の代わり。ペイロードの alert_id か
// agent_id から、決めておいたテナントを返す。知らない ID は ""（不明）。
func fakeTenantOf(owner map[string]string) func(context.Context, string, []byte) string {
	return func(_ context.Context, _ string, payload []byte) string {
		var m map[string]string
		_ = json.Unmarshal(payload, &m)
		if t := m["tenant_id"]; t != "" {
			return t
		}
		if t := owner[m["alert_id"]]; t != "" {
			return t
		}
		return owner[m["agent_id"]]
	}
}

func addTenantClient(h *WebSocketHub, m map[string]*sseClient, id, agentID, tenant string) *sseClient {
	c := &sseClient{id: id, ch: make(chan []byte, 8), agentID: agentID, tenantID: tenant}
	h.mu.Lock()
	m[id] = c
	h.mu.Unlock()
	return c
}

// nothing は c に何も届いていないこと。
func nothing(t *testing.T, name string, c *sseClient) {
	t.Helper()
	select {
	case got := <-c.ch:
		t.Errorf("%s に届いてはいけない配信が届いた: %s", name, got)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestRelayAlert_OnlyReachesTheAlertsTenant(t *testing.T) {
	h := NewWebSocketHub(nil, fakeTenantOf(map[string]string{"alert-of-A": wsTenantA}))
	a := addTenantClient(h, h.clients, "a", "", wsTenantA)
	b := addTenantClient(h, h.clients, "b", "", wsTenantB)
	def := addTenantClient(h, h.clients, "def", "", store.DefaultTenantID)

	h.relayAlert("alerts.new", []byte(`{"alert_id":"alert-of-A"}`))

	var got map[string]any
	if err := json.Unmarshal(recv(t, a), &got); err != nil || got["type"] != "alert" {
		t.Fatalf("テナント A の接続に alert が届かない: %v %v", got, err)
	}
	nothing(t, "テナント B の接続", b)
	nothing(t, "既定テナントの接続", def)
}

// TestRelayAlert_EngineAlertResolvesFromSubject は detection の Engine.publishAlert
// の形（alerts.<id> に StoredAlert をタグ無しで載せる。鍵は "ID"・"AgentID"）でも
// テナントが引けること。ペイロードだけを見ると引けず、既定テナントにしか届かない。
func TestRelayAlert_EngineAlertResolvesFromSubject(t *testing.T) {
	h := NewWebSocketHub(nil, fakeTenantOf(map[string]string{"engine-alert-1": wsTenantA}))
	a := addTenantClient(h, h.clients, "a", "", wsTenantA)
	def := addTenantClient(h, h.clients, "def", "", store.DefaultTenantID)

	h.relayAlert("alerts.engine-alert-1", []byte(`{"ID":"engine-alert-1","AgentID":"agent-x","Title":"t"}`))

	recv(t, a)
	nothing(t, "既定テナントの接続", def)
}

// TestRelayAlert_UnknownTenantGoesToDefaultOnly は、テナントの引けないアラートを
// 全テナントへ開かないこと（webhook・通知と同じ読み）。
func TestRelayAlert_UnknownTenantGoesToDefaultOnly(t *testing.T) {
	h := NewWebSocketHub(nil, fakeTenantOf(nil))
	b := addTenantClient(h, h.clients, "b", "", wsTenantB)
	def := addTenantClient(h, h.clients, "def", "", store.DefaultTenantID)

	h.relayAlert("alerts.new", []byte(`{"alert_id":"unknown"}`))

	recv(t, def)
	nothing(t, "テナント B の接続", b)
}

// TestRelayAlert_NoResolverIsDefaultOnly は、テナントの引き方を配線し忘れても
// 全テナントへは流れないこと。
func TestRelayAlert_NoResolverIsDefaultOnly(t *testing.T) {
	h := NewWebSocketHub(nil, nil)
	b := addTenantClient(h, h.clients, "b", "", wsTenantB)
	def := addTenantClient(h, h.clients, "def", "", store.DefaultTenantID)

	h.relayAlert("alerts.new", []byte(`{"alert_id":"x"}`))

	recv(t, def)
	nothing(t, "テナント B の接続", b)
}

// TestRelayAlert_DoesNotReachAgentStreams は、端末を見ている接続へ全体の
// アラートを流さないこと。以前は agentID の有無を見ずに h.clients 全部へ送っていた。
func TestRelayAlert_DoesNotReachAgentStreams(t *testing.T) {
	h := NewWebSocketHub(nil, fakeTenantOf(map[string]string{"alert-of-A": wsTenantA}))
	watcher := addTenantClient(h, h.clients, "w", "agent-A2", wsTenantA)

	h.relayAlert("alerts.new", []byte(`{"alert_id":"alert-of-A"}`))

	nothing(t, "端末 agent-A2 を見ている接続", watcher)
}

func TestRelayAgentEvent_FiltersByAgentAndTenant(t *testing.T) {
	h := NewWebSocketHub(nil, fakeTenantOf(map[string]string{"agent-A": wsTenantA}))
	match := addTenantClient(h, h.clients, "match", "agent-A", wsTenantA)
	otherAgent := addTenantClient(h, h.clients, "other", "agent-A2", wsTenantA)
	all := addTenantClient(h, h.clients, "all", "", wsTenantA)
	// 端末 ID を名乗っても、テナントが違えば届かない（接続前の 404 を抜けた場合の守り）。
	foreign := addTenantClient(h, h.clients, "foreign", "agent-A", wsTenantB)

	h.relayAgentEvent("agent.events.agent-A.process", []byte(`{"pid":1}`))

	var got map[string]any
	if err := json.Unmarshal(recv(t, match), &got); err != nil || got["type"] != "event" {
		t.Fatalf("端末 agent-A を見ている接続に event が届かない: %v %v", got, err)
	}
	nothing(t, "別の端末を見ている接続", otherAgent)
	nothing(t, "/ws/alerts の接続", all)
	nothing(t, "別テナントの接続", foreign)
}

func TestRelayCloudAndBilling_FilterByTenant(t *testing.T) {
	h := NewWebSocketHub(nil, fakeTenantOf(nil))
	cloudA := addTenantClient(h, h.cloudClients, "ca", "", wsTenantA)
	cloudDef := addTenantClient(h, h.cloudClients, "cd", "", store.DefaultTenantID)
	billA := addTenantClient(h, h.billingClients, "ba", "", wsTenantA)
	billB := addTenantClient(h, h.billingClients, "bb", "", wsTenantB)

	// cloud_integrations はテナントの列を持たない —— 名乗らないイベントは既定テナントだけ。
	h.relayCloud("cloud.events.aws", []byte(`{"provider":"aws"}`))
	recv(t, cloudDef)
	nothing(t, "テナント A のクラウド接続", cloudA)

	h.relayBilling("billing.subscription", []byte(`{"tenant_id":"`+wsTenantA+`"}`))
	var got map[string]any
	if err := json.Unmarshal(recv(t, billA), &got); err != nil || got["type"] != "billing.subscription" {
		t.Fatalf("テナント A の課金接続に届かない: %v %v", got, err)
	}
	nothing(t, "テナント B の課金接続", billB)
}

// TestHandleAgentEvents_RequiresAgentID は、端末 ID が空のまま全体購読に
// 落ちないこと（gin の下で PathValue が空だった壊れ方そのもの）。
func TestHandleAgentEvents_RequiresAgentID(t *testing.T) {
	h := NewWebSocketHub(nil, nil)
	w := httptest.NewRecorder()
	h.HandleAgentEvents(w, httptest.NewRequest(http.MethodGet, "/ws/agents//events", nil), "", wsTenantA)
	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", w.Code)
	}
	if n := len(h.clients); n != 0 {
		t.Errorf("端末 ID の無い接続が %d 件登録された", n)
	}
}

// TestServeSSE_RequiresTenant は、テナントを名乗らない接続を受けないこと。
func TestServeSSE_RequiresTenant(t *testing.T) {
	h := NewWebSocketHub(nil, nil)
	for name, call := range map[string]func(http.ResponseWriter, *http.Request){
		"alerts":  func(w http.ResponseWriter, r *http.Request) { h.HandleAlerts(w, r, "") },
		"agent":   func(w http.ResponseWriter, r *http.Request) { h.HandleAgentEvents(w, r, "agent-A", "") },
		"cloud":   func(w http.ResponseWriter, r *http.Request) { h.HandleCloudEvents(w, r, "") },
		"billing": func(w http.ResponseWriter, r *http.Request) { h.HandleBillingEvents(w, r, "") },
	} {
		w := httptest.NewRecorder()
		call(w, httptest.NewRequest(http.MethodGet, "/ws/x", nil))
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", name, w.Code)
		}
	}
	if len(h.clients)+len(h.cloudClients)+len(h.billingClients) != 0 {
		t.Error("テナントの無い接続が登録された")
	}
}

// TestRelayBilling_StripeNotificationReachesPlatformTenantOnly は、課金ハンドラ
// （billing.Handler.notifyProcessed）が出す形の知らせが、名乗ったテナントの
// 課金接続にだけ届き、画面の期待する type（billing.<種別>）になること。
func TestRelayBilling_StripeNotificationReachesPlatformTenantOnly(t *testing.T) {
	h := NewWebSocketHub(nil, func(_ context.Context, _ string, payload []byte) string {
		var m map[string]string
		_ = json.Unmarshal(payload, &m)
		return m["tenant_id"] // store.EventTenantOf も tenant_id を最初に見る
	})
	platform := addTenantClient(h, h.billingClients, "p", "", store.DefaultTenantID)
	other := addTenantClient(h, h.billingClients, "o", "", wsTenantB)

	h.relayBilling("billing.customer_subscription_updated",
		[]byte(`{"event_id":"evt_1","type":"customer.subscription.updated","tenant_id":"`+store.DefaultTenantID+`"}`))

	var got map[string]any
	if err := json.Unmarshal(recv(t, platform), &got); err != nil || got["type"] != "billing.customer_subscription_updated" {
		t.Fatalf("運用者のテナントの課金接続に届かない: %v %v", got, err)
	}
	nothing(t, "別テナントの課金接続", other)
}
