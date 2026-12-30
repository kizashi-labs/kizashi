package notification

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/nats-io/nats.go"

	"github.com/edr-platform/server/internal/safego"
	"github.com/edr-platform/server/internal/store"
)

// WebSocketHub manages SSE client connections and broadcasts real-time
// alert and event updates to connected dashboards.
//
// Uses Server-Sent Events (SSE) instead of WebSocket to avoid external
// dependencies. SSE is sufficient for server→browser push.
//
// ## 配信は接続者のテナントに絞る（技術見直し 2026-12-18 の B9）
//
// 以前は 4 本とも**テナントを見ずに全接続へ流していた**。しかも
// `/ws/agents/:id/events` は gin の下で `r.PathValue("id")` を読んでいて、
// gin は net/http の PathValue を埋めないので**常に空** —— 端末を絞る
// はずの接続が `/ws/alerts` と同じ「全端末・全テナントのアラート」を
// 受けていた（agentID が空の接続は Broadcast の宛先に入る）。
//
// いまは接続ごとにテナント（認証が置いた JWT／APIキーのテナント）を持たせ、
// 配信のたびにイベントのテナントを tenantOf（store.EventTenantOf）で引いて
// store.SameTenant で比べる。**引けなかったイベントは既定テナントにだけ届く**
// （webhook・通知と同じ読み。全テナントへは開かない）。tenantOf が無い
// （NATS も DB も無い試験・構成）ときも同じで、既定テナントにだけ届く。
// テナントを名乗らない接続は受け付けない（400）。
type WebSocketHub struct {
	mu             sync.RWMutex
	clients        map[string]*sseClient
	cloudClients   map[string]*sseClient
	billingClients map[string]*sseClient
	nc             *nats.Conn
	// tenantOf は NATS のイベントのテナントを引く（store.EventTenantOf）。
	tenantOf func(ctx context.Context, subject string, payload []byte) string
}

type sseClient struct {
	id       string
	ch       chan []byte
	agentID  string // if non-empty, only receives events for this agent
	tenantID string // 接続者のテナント。これと同じテナントのイベントだけを受ける
}

// NewWebSocketHub は SSE ハブを作って NATS の購読を始める。tenantOf は
// イベントのテナントを引く関数（cmd/api では store.EventTenantOf(pool)）。
// nil なら全イベントを「テナント不明＝既定テナント」として扱う。
func NewWebSocketHub(nc *nats.Conn, tenantOf func(ctx context.Context, subject string, payload []byte) string) *WebSocketHub {
	hub := &WebSocketHub{
		clients:        make(map[string]*sseClient),
		cloudClients:   make(map[string]*sseClient),
		billingClients: make(map[string]*sseClient),
		nc:             nc,
		tenantOf:       tenantOf,
	}
	safego.Loop("notification.WebSocketHub.subscribeNATS", func() { hub.subscribeNATS() })
	return hub
}

// HandleAlerts streams the caller's tenant's alert events to connected browsers.
// GET /ws/alerts  (kept at /ws/alerts for backwards compatibility)
func (h *WebSocketHub) HandleAlerts(w http.ResponseWriter, r *http.Request, tenantID string) {
	h.serveSSE(w, r, h.clients, "", "", tenantID, "SSEクライアントが切断しました")
}

// HandleAgentEvents streams events for a single agent.
// GET /ws/agents/:id/events
//
// ★agentID は呼び手（ルータ）が gin の c.Param("id") で渡すこと。以前ここは
// r.PathValue("id") を読んでいて、gin の下では常に空だった（型の上では
// 正しく見えるので、検査もビルドも通る）。空の agentID は断る ——
// 空のまま登録すると /ws/alerts と同じ全アラートの購読になるため。
// 端末が呼び手のテナントのものかは、ルータが RequireAgentInCallerTenant で
// 接続前に確かめる（他テナントの端末は 404）。
func (h *WebSocketHub) HandleAgentEvents(w http.ResponseWriter, r *http.Request, agentID, tenantID string) {
	if agentID == "" {
		http.Error(w, "agent id is required", http.StatusBadRequest)
		return
	}
	h.serveSSE(w, r, h.clients, agentID, "", tenantID, "SSEクライアントが切断しました")
}

// HandleCloudEvents streams cloud provider events to connected browsers.
// GET /ws/cloud
func (h *WebSocketHub) HandleCloudEvents(w http.ResponseWriter, r *http.Request, tenantID string) {
	h.serveSSE(w, r, h.cloudClients, "", "cloud", tenantID, "クラウドSSEクライアントが切断しました")
}

// HandleBillingEvents streams Stripe subscription events to admin billing dashboards.
// GET /ws/billing
func (h *WebSocketHub) HandleBillingEvents(w http.ResponseWriter, r *http.Request, tenantID string) {
	h.serveSSE(w, r, h.billingClients, "", "billing", tenantID, "課金SSEクライアントが切断しました")
}

// serveSSE は 4 本の SSE に共通の接続の一生（登録・挨拶・心拍・切断）。
// 以前は 3 つの写しがあった。stream が空なら挨拶に stream を載せない
// （/ws/alerts と /ws/agents/:id/events の従来の形）。
func (h *WebSocketHub) serveSSE(w http.ResponseWriter, r *http.Request, set map[string]*sseClient, agentID, stream, tenantID, byeMsg string) {
	// テナントの分からない接続は受けない。空を「全テナント」とも「既定テナント」とも
	// 読み替えない（ensureOwnedByCallerTenant と同じ扱い）。
	if tenantID == "" {
		http.Error(w, "tenant is required", http.StatusBadRequest)
		return
	}

	// Verify the response writer supports streaming (http.Flusher)
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming not supported", http.StatusInternalServerError)
		return
	}

	// Set SSE headers
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	// CORS is handled by the router-level middleware; do not override here.

	client := &sseClient{
		id:       generateWSID(),
		ch:       make(chan []byte, 256),
		agentID:  agentID,
		tenantID: tenantID,
	}

	h.mu.Lock()
	set[client.id] = client
	h.mu.Unlock()

	defer func() {
		h.mu.Lock()
		delete(set, client.id)
		h.mu.Unlock()
	}()

	hello := map[string]interface{}{
		"type":      "connected",
		"client_id": client.id,
		"timestamp": time.Now(),
	}
	if stream != "" {
		hello["stream"] = stream
	}
	welcome, _ := json.Marshal(hello)
	fmt.Fprintf(w, "data: %s\n\n", welcome)
	flusher.Flush()

	// Heartbeat ticker to keep the connection alive
	heartbeat := time.NewTicker(30 * time.Second)
	defer heartbeat.Stop()

	for {
		select {
		case msg := <-client.ch:
			fmt.Fprintf(w, "data: %s\n\n", msg)
			flusher.Flush()

		case <-heartbeat.C:
			fmt.Fprintf(w, ": heartbeat\n\n")
			flusher.Flush()

		case <-r.Context().Done():
			slog.Debug(byeMsg, "client", client.id)
			return
		}
	}
}

// Broadcast sends a message to the /ws/alerts clients of tenantID. "" means
// the event's tenant is unknown: only the default tenant's clients receive it.
//
// 端末を見ている接続（/ws/agents/:id/events）には送らない。以前は送っていて、
// 端末の画面のはずの購読が全端末のアラートを受けていた（alerts.new は
// alert_id しか載せないので、ここでは端末で絞れない）。
func (h *WebSocketHub) Broadcast(tenantID string, msg interface{}) {
	h.fanOut(h.clients, tenantID, func(c *sseClient) bool { return c.agentID == "" }, msg, "SSEクライアントのバッファが満杯です")
}

// BroadcastCloud sends a message to the cloud event SSE clients of tenantID.
func (h *WebSocketHub) BroadcastCloud(tenantID string, msg interface{}) {
	h.fanOut(h.cloudClients, tenantID, nil, msg, "クラウドSSEクライアントのバッファが満杯です")
}

// BroadcastBilling sends a billing event to the billing SSE clients of tenantID.
func (h *WebSocketHub) BroadcastBilling(tenantID string, msg interface{}) {
	h.fanOut(h.billingClients, tenantID, nil, msg, "課金SSEクライアントのバッファが満杯です")
}

// BroadcastToAgent sends a message only to clients of tenantID watching agentID.
func (h *WebSocketHub) BroadcastToAgent(tenantID, agentID string, msg interface{}) {
	h.fanOut(h.clients, tenantID, func(c *sseClient) bool { return c.agentID == agentID }, msg, "")
}

// fanOut は set のうち、テナントが一致し（store.SameTenant）、only を満たす
// クライアントへ msg を送る。詰まったクライアントは飛ばす（全体を止めない）。
func (h *WebSocketHub) fanOut(set map[string]*sseClient, tenantID string, only func(*sseClient) bool, msg interface{}, fullMsg string) {
	data, err := json.Marshal(msg)
	if err != nil {
		return
	}

	h.mu.RLock()
	defer h.mu.RUnlock()

	for _, client := range set {
		if !store.SameTenant(client.tenantID, tenantID) {
			continue
		}
		if only != nil && !only(client) {
			continue
		}
		select {
		case client.ch <- data:
		default:
			if fullMsg != "" {
				slog.Debug(fullMsg, "client", client.id)
			}
		}
	}
}

// hasClients は set に接続が 1 つでもあるか。無ければイベントのテナントを
// 引かない（誰も見ていないのに配信ごとに DB を引かない）。
func (h *WebSocketHub) hasClients(set map[string]*sseClient) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(set) > 0
}

// eventTenant は NATS のイベント 1 件のテナントを引く。"" は不明（既定テナントにだけ届く）。
func (h *WebSocketHub) eventTenant(subject string, payload []byte) string {
	return resolveEventTenant(context.Background(), h.tenantOf, subject, payload)
}

// subscribeNATS listens for alert events on NATS and broadcasts them.
func (h *WebSocketHub) subscribeNATS() {
	if h.nc == nil {
		return
	}

	// Subscribe to all alert topics
	if _, err := h.nc.Subscribe("alerts.>", safego.Callback("notification.nats:alerts.>", func(msg *nats.Msg) {
		h.relayAlert(msg.Subject, msg.Data)
	})); err != nil {
		slog.Warn("NATSアラートサブスクリプション失敗", "error", err)
	}

	// Subscribe to billing events → broadcast to billing SSE clients
	if _, err := h.nc.Subscribe("billing.>", safego.Callback("notification.nats:billing.>", func(msg *nats.Msg) {
		h.relayBilling(msg.Subject, msg.Data)
	})); err != nil {
		slog.Warn("NATS課金サブスクリプション失敗", "error", err)
	}

	// Subscribe to cloud provider events → broadcast to cloud SSE clients
	if _, err := h.nc.Subscribe("cloud.events.>", safego.Callback("notification.nats:cloud.events.>", func(msg *nats.Msg) {
		h.relayCloud(msg.Subject, msg.Data)
	})); err != nil {
		slog.Warn("NATSクラウドイベントサブスクリプション失敗", "error", err)
	}

	// Subscribe to agent-specific events
	if _, err := h.nc.Subscribe("agent.events.>", safego.Callback("notification.nats:agent.events.>", func(msg *nats.Msg) {
		h.relayAgentEvent(msg.Subject, msg.Data)
	})); err != nil {
		slog.Warn("NATSエージェントイベントサブスクリプション失敗", "error", err)
	}
}

// relayAlert は alerts.> の 1 件を、そのアラートのテナントの接続へ流す。
// NATS の購読と試験が同じ道を通るように、コールバックから切り出してある。
func (h *WebSocketHub) relayAlert(subject string, data []byte) {
	if !h.hasClients(h.clients) {
		return
	}
	h.Broadcast(h.eventTenant(subject, data), map[string]interface{}{
		"type":  "alert",
		"topic": subject,
		"data":  json.RawMessage(data),
		"time":  time.Now(),
	})
}

// relayBilling は billing.> の 1 件を流す。
func (h *WebSocketHub) relayBilling(subject string, data []byte) {
	if !h.hasClients(h.billingClients) {
		return
	}
	parts := splitSubject(subject)
	kind := ""
	if len(parts) > 1 {
		kind = parts[1]
	}
	h.BroadcastBilling(h.eventTenant(subject, data), map[string]interface{}{
		"type":  "billing." + kind,
		"topic": subject,
		"data":  json.RawMessage(data),
		"time":  time.Now(),
	})
}

// relayCloud は cloud.events.> の 1 件を流す。クラウド連携（cloud_integrations）は
// テナントの列を持たないので、ペイロードが tenant_id を名乗らない限り
// 既定テナントの接続にだけ届く。
func (h *WebSocketHub) relayCloud(subject string, data []byte) {
	if !h.hasClients(h.cloudClients) {
		return
	}
	h.BroadcastCloud(h.eventTenant(subject, data), map[string]interface{}{
		"type":  "cloud_event",
		"topic": subject,
		"data":  json.RawMessage(data),
		"time":  time.Now(),
	})
}

// relayAgentEvent は agent.events.<agentID>.… の 1 件を、その端末を見ている
// 同じテナントの接続へ流す。
func (h *WebSocketHub) relayAgentEvent(subject string, data []byte) {
	parts := splitSubject(subject)
	if len(parts) < 3 || parts[2] == "" {
		return
	}
	if !h.hasClients(h.clients) {
		return
	}
	h.BroadcastToAgent(h.eventTenant(subject, data), parts[2], map[string]interface{}{
		"type": "event",
		"data": json.RawMessage(data),
		"time": time.Now(),
	})
}

// generateWSID は SSE クライアントの識別子を返す。
//
// 以前は時刻をナノ秒まで整形しただけだった。クライアントは ID をキーにした
// マップで管理されるため、同一ナノ秒に 2 本接続すると片方が上書きされ、
// 配信を受け取れないまま残り続ける。time.Now() の分解能は環境依存で、
// 分解能の粗いホストではこれが現実的に起こりうる。
//
// 時刻に乱数を足して衝突を実質的に無くす。時刻を残すのは、ログに出た ID から
// 接続時刻を読み取れる利点があるため。
func generateWSID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand が読めないのは異常事態。時刻だけにフォールバックする
		// (従来と同じ挙動) が、ID の一意性は保証されなくなる。
		slog.Warn("SSEクライアントID用の乱数生成に失敗しました", "error", err)
		return formatTime(time.Now())
	}
	return formatTime(time.Now()) + "-" + hex.EncodeToString(b[:])
}

func formatTime(t time.Time) string {
	return t.Format("20060102150405.000000000")
}

func splitSubject(s string) []string {
	var parts []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '.' {
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	return parts
}
