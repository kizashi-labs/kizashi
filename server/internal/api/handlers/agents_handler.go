package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"time"

	apimw "github.com/edr-platform/server/internal/api/middleware"
	"github.com/edr-platform/server/internal/isolation"
	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/store"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/agentstatus"
)

// AgentHandler provides endpoint management handlers.
type AgentHandler struct {
	Store           *store.AgentStore
	Commander       agentCommander
	ResponseActions responseAuditor
	// Isolator is the only way this handler may isolate or release an endpoint.
	//
	// nil のときは 200 を返さず 503 で断る。「押せたのに何も起きない」は、
	// この一連の変更が潰している「実行していないのに成功と報告する」形そのもの
	// なので、結線漏れが成功に見えてはいけない。
	Isolator   endpointIsolator
	Alerts     *store.AlertStore
	Quarantine *store.QuarantineStore
	// YARAMatches は走査結果で当たった規則のマッチ回数を数える先。
	// nil なら数えない（画面のマッチ回数が進まないだけで、受信は続ける）。
	YARAMatches yaraMatchRecorder
	Pool        *pgxpool.Pool // for cross-table queries (processes)
	// UninstallGuardProvider supplies the tenant's uninstall-password material
	// to attach to heartbeat responses, or nil when none is configured.
	//
	// A function rather than a store handle so this handler keeps no dependency
	// on uninstall protection and stays constructible without it — the
	// registration test builds every handler with zero values, and a nil store
	// here would turn a heartbeat into a panic. Nil provider simply means the
	// field is omitted and agents keep whatever guard they already hold.
	UninstallGuardProvider func(*gin.Context) map[string]any

	// RuleVersions reports the rule-bundle version currently being distributed,
	// or nil when distribution is not wired.
	//
	// ハートビートの応答に載せる版の出どころ。**配布の口と同じ実体**を
	// 指すこと —— 別々に読むと、名乗る版と配る中身がずれます
	// （台帳 P4-21、docs/design/ルール配布設計.md 3-3-1 の「定期確認」）。
	//
	// 関数ではなく小さなインタフェースにしてあるのは、**名乗るだけで
	// 配れない**実装を混ぜられないようにするためです。
	RuleVersions publishedRuleVersions
}

// yaraMatchRecorder is the part of store.YARAStore that ReportScanResults needs.
type yaraMatchRecorder interface {
	RecordMatchesByName(ctx context.Context, counts map[string]int) (int, error)
}

// publishedRuleVersions is the part of AgentRulesHandler the heartbeat needs.
type publishedRuleVersions interface {
	// PublishedVersion returns "" when nothing verifiable is published.
	PublishedVersion() string
}

// agentCommander is the subset of store.CommandStore this handler dispatches
// through. It is an interface so a DISPATCH FAILURE can be exercised in a test:
// the defect this guards against is a containment command that fails to reach the
// endpoint while the database, the audit trail and the HTTP response all report
// success. That path had no coverage because the field was a concrete type and a
// failing commander could not be injected.
//
// 隔離と隔離解除はここに無い。それだけは isolation.Gatekeeper を通す
// （internal/isolation の冒頭を参照）。
type agentCommander interface {
	Scan(ctx context.Context, agentID, scanType, triggeredBy, commandID string) error
	ScanCancel(ctx context.Context, agentID, triggeredBy, commandID string) error
	KillProcess(ctx context.Context, agentID string, pid uint32, reason, commandID string) error
	QuarantineFile(ctx context.Context, agentID, path, alertID, commandID string) error
	RestoreFile(ctx context.Context, agentID, quarantineID, restorePath, commandID string) error
}

// endpointIsolator is the subset of isolation.Gatekeeper the handlers use.
//
// 手動隔離もここを通す。経路ごとに記録の作法が違うと、結局どの経路が
// 何を残すのかを人が覚えることになる。実際それで、実隔離が
// response_actions に一行も残らない経路が生き残っていた。
type endpointIsolator interface {
	Isolate(ctx context.Context, req isolation.Request) (isolation.Result, error)
	Unisolate(ctx context.Context, req isolation.Request) (isolation.Result, error)
}

// responseAuditor records what was attempted and whether it was dispatched.
type responseAuditor interface {
	// Record returns the new row's id so a later result notification can move it
	// to a terminal state via Complete.
	Record(ctx context.Context, agentID, actionType, status, triggeredBy string, details interface{}) (string, error)
	RecordFailure(ctx context.Context, agentID, actionType, triggeredBy, errMsg string, details interface{}) error
	Complete(ctx context.Context, id, status, errMsg string) error
	List(ctx context.Context, agentID string, limit, offset int) ([]*store.ResponseAction, int, error)
}

// NewAgentHandler creates a new AgentHandler.
func NewAgentHandler(s *store.AgentStore, cmd *store.CommandStore) *AgentHandler {
	h := &AgentHandler{Store: s}
	// Assign only when non-nil: storing a typed nil pointer in an interface makes
	// every `h.Commander != nil` guard true and the next call panics.
	if cmd != nil {
		h.Commander = cmd
	}
	return h
}

// List returns a paginated list of agents with optional filtering.
// GET /api/v1/agents?os=windows&status=online&page=1&per_page=20
// Also accepts "limit" as an alias for "per_page".
func (h *AgentHandler) List(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	perPage, _ := strconv.Atoi(c.DefaultQuery("per_page", "0"))
	if perPage <= 0 {
		perPage, _ = strconv.Atoi(c.DefaultQuery("limit", "20"))
	}
	page, perPage, _ = clampPageParams(page, perPage, 20, 1000)

	filter := store.AgentFilter{
		OSType:  c.Query("os"),
		Status:  c.Query("status"),
		GroupID: c.Query("group_id"),
		Search:  c.Query("search"),
		Limit:   perPage,
		Offset:  (page - 1) * perPage,
	}

	agents, total, err := h.Store.ListAgents(c.Request.Context(), filter)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "エージェント一覧の取得に失敗しました"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"data":     agents,
		"total":    total,
		"page":     page,
		"per_page": perPage,
		"has_more": (page * perPage) < total,
	})
}

// Get returns a single agent by ID.
// GET /api/v1/agents/:id
func (h *AgentHandler) Get(c *gin.Context) {
	id := c.Param("id")
	agent, err := h.Store.GetAgentByID(c.Request.Context(), id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "エージェントが見つかりません"})
		return
	}
	c.JSON(http.StatusOK, agent)
}

// Generations lists the earlier rows of the same physical host.
//
// GET /api/v1/agents/:id/generations
//
// **何のために在るか。** 再インストールすると端末は別の ID で登録され直す
// （設定と証明書が消えて旧 ID を名乗れないため）。読む側は退役端末を外すので
// （#2040・#2059）、割れた古い行のアラートは**どの画面にも出ない**。
// 実測 (2026-11-23、検証 EC2): 退役 6 行が「誰にも見えない open」を 9,674 件
// 抱えていた（97% が 1 台の Windows 機の 2 行）。台帳は P4-36。
//
// ★**行は統合しない。** 同じ指紋の行を並べるだけで、`alerts.agent_id` は
// 1 行も書き換えない。指紋はクローンした AMI で一致するので、**機械で
// 同一と決めてはいけない**（migration 565 のコメント）。hostname と時刻を
// 一緒に返すのは、人が見て判断するためである。
//
// 指紋を送らない旧版の端末では空の一覧が返る（誤りではない）。
func (h *AgentHandler) Generations(c *gin.Context) {
	id := c.Param("id")
	// 他テナントの端末の世代を覗けないこと（Update と同じ確認）。
	if !h.ensureAgentInTenant(c, id) {
		return
	}
	gens, err := h.Store.PriorGenerations(c.Request.Context(), id)
	if err != nil {
		// ★**失敗を空の一覧で答えない。** 「この端末には前の世代が無い」と
		// 「数えられなかった」は別の答えである（前者だと、見えない未対応が
		// 在るのに「無い」と読める）。
		c.JSON(http.StatusInternalServerError, gin.H{"error": "端末の世代を取得できませんでした"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"generations": gens, "total": len(gens)})
}

// Update updates agent metadata (PUT replaces, PATCH merges).
// PUT /api/v1/agents/:id  — replaces tags and group_id
// PATCH /api/v1/agents/:id — updates only provided fields
func (h *AgentHandler) Update(c *gin.Context) {
	id := c.Param("id")

	var raw map[string]json.RawMessage
	if err := c.ShouldBindJSON(&raw); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "無効なリクエストです"})
		return
	}
	// 以前は持ち主を見ておらず、他テナントの端末のタグとグループを書き換えられた。
	if !h.ensureAgentInTenant(c, id) {
		return
	}

	// For PATCH, fetch current values and only override provided fields.
	current, err := h.Store.GetAgentByID(c.Request.Context(), id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "エージェントが見つかりません"})
		return
	}

	tags := current.Tags
	groupID := current.GroupID

	if v, ok := raw["tags"]; ok {
		var t []string
		if err := json.Unmarshal(v, &t); err == nil {
			tags = t
		}
	}
	if v, ok := raw["group_id"]; ok {
		var g *string
		if err := json.Unmarshal(v, &g); err == nil {
			groupID = g
		}
		// 入れる先のグループも呼び出し元のテナントのものに限る。他テナントの
		// グループに入れると、そのテナントのポリシー割り当てが届いてしまう。
		if groupID != nil && *groupID != "" && !h.ownsGroup(c, *groupID) {
			return
		}
	}

	if err := h.Store.UpdateAgentMeta(c.Request.Context(), id, tags, groupID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "エージェントの更新に失敗しました"})
		return
	}

	agent, err := h.Store.GetAgentByID(c.Request.Context(), id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "エージェントが見つかりません"})
		return
	}

	c.JSON(http.StatusOK, agent)
}

// respondAgentWriteError distinguishes "その端末は無い" from "書き込みが失敗した".
//
// **以前はどんな失敗も 404「エージェントが見つかりません」でした。** 実測
// (2026-09-23、DB 付きで初めて回したとき): CHECK 制約違反 (SQLSTATE 23514) が
// そのまま 404 になり、**画面には「端末が見つかりません」とだけ出ました。**
// 端末は在るのに消せない、という一番知りたい事実がどこにも残りません。
func respondAgentWriteError(c *gin.Context, err error) {
	if errors.Is(err, store.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "エージェントが見つかりません"})
		return
	}
	slog.Error("エージェントの削除に失敗しました", "agent_id", c.Param("id"), "error", err)
	c.JSON(http.StatusInternalServerError, gin.H{"error": "エージェントの削除に失敗しました"})
}

// Delete retires an agent: it disappears from the endpoint list and stops
// counting against the plan's agent limit, but its history is kept.
// DELETE /api/v1/agents/:id
//
// **既定で履歴を消さないのは、消す方が既定だと事故になるためです。**
// agents を参照する外部キーは 23 本あり大半が ON DELETE CASCADE なので、
// 以前のこのハンドラ（`DELETE FROM agents`）は、一覧の削除ボタン 1 回で
// その端末のアラート・脆弱性・隔離ファイルを全部消していました。
// 本当に消すときだけ `?purge=true` を付けます。
func (h *AgentHandler) Delete(c *gin.Context) {
	id := c.Param("id")

	if c.Query("purge") == "true" {
		if err := h.Store.DeleteAgent(c.Request.Context(), id); err != nil {
			respondAgentWriteError(c, err)
			return
		}
		c.JSON(http.StatusOK, gin.H{
			"message": "エージェントと関連する履歴を完全に削除しました",
			"id":      id, "purged": true,
		})
		return
	}

	if err := h.Store.RetireAgent(c.Request.Context(), id); err != nil {
		respondAgentWriteError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"message": "エージェントを一覧から削除しました（アラート履歴は保持されます）",
		"id":      id, "purged": false,
	})
}

// ensureAgentInTenant is an application-layer defense-in-depth check for
// response-action endpoints that issue a command to an endpoint by :id. It
// writes the response and returns false when the caller must not proceed, so
// the command is never issued. It closes cross-tenant BOLA even when
// PostgreSQL RLS is not enforcing (e.g. the app still connects as a superuser
// role) and for command paths that never touch the RLS-protected agents row.
//
// **以前は「リクエストにテナントが無ければ素通し」でした**
// （`if tid == "" { return true }`、コメントは「single-tenant mode」）。
// その読みは、APIキー認証では成り立ちません —— `router.go` は構成に
// 関係なく `c.Set("tenant_id", "")` を無条件に置きます。ログインは必ず
// テナントを載せる（既定値に倒してでも）ので、**空になるのは実質
// APIキーだけです。**
//
// 下の層も止めませんでした。`AgentBelongsToTenant` は呼ばれず、RLS の
// 方針は `app.tenant_id` が空文字なら全テナント可として扱い、
// `TenantMiddleware` は空のときに ctx へ入れないのでそれが設定された
// ままになります。**塞ぐために書かれた関数を、いちばん通り抜けるのが
// APIキーでした。** 実測で、テナントを名乗らないリクエストが他テナントの
// 端末を隔離できました（agent_tenant_guard_test.go）。
//
// いまは端末の側に持ち主を訊きます。**構成の話（この配備にテナントが
// あるか）と認証の話（この呼び出し元が名乗れるか）を混ぜません。**
// 持ち主が書かれていて呼び出し元が名乗れないなら、通しません。
//
// 端末の持ち主は必ず書かれています（agents.tenant_id は migration 525 で
// NOT NULL）。以前は「書かれていなければテナント分離の無い配備なので素通し」
// でしたが、それは NULL の行 1 本を全テナントに開いた端末にする例外でした。
// 書かれていない行が来たら、**素通しせずに断ります**（errAgentWithoutTenant）。
func (h *AgentHandler) ensureAgentInTenant(c *gin.Context, agentID string) bool {
	return ensureAgentInCallerTenant(c, h.Store, agentID)
}

// agentTenantLookup is satisfied by store.AgentStore.
type agentTenantLookup interface {
	AgentTenant(ctx context.Context, agentID string) (tenant string, found bool, err error)
}

// ensureAgentInCallerTenant is ensureAgentInTenant for any handler that acts on
// an endpoint by ID. It writes the response itself when it says no.
//
// 隔離のように端末を名指しで操作する経路は、すべてここを通すこと。
// quarantine-actions は通しておらず、他テナントの端末 ID を書くだけで
// 隔離も解除もできた。
func ensureAgentInCallerTenant(c *gin.Context, agents agentTenantLookup, agentID string) bool {
	return ensureOwnedByCallerTenant(c, "エージェント", func(ctx context.Context) (string, bool, error) {
		tenant, found, err := agents.AgentTenant(ctx, agentID)
		if err == nil && found && tenant == "" {
			// ensureOwnedByCallerTenant は「持ち主なし」を素通しにする（ポリシーや
			// グループには全テナント共通の行がある）。端末にはその場合が無いので、
			// ここで失敗に変えて、全テナントへ開かないようにする。
			slog.Error("持ち主の書かれていない端末への操作を断りました（agents.tenant_id は NOT NULL のはず）",
				"agent_id", agentID)
			return "", false, errAgentWithoutTenant
		}
		return tenant, found, err
	})
}

// errAgentWithoutTenant is what ensureAgentInCallerTenant reports for an
// endpoint row with no tenant written — which migration 525 forbids.
var errAgentWithoutTenant = errors.New("端末の持ち主（agents.tenant_id）が書かれていません")

// RequireAgentInCallerTenant guards a whole route group under /agents/:param/…
// with ensureAgentInCallerTenant, so a handler added to the group later cannot
// forget it. Nil agents refuses rather than passing everything through.
func RequireAgentInCallerTenant(agents agentTenantLookup, param string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if agents == nil {
			c.AbortWithStatusJSON(http.StatusServiceUnavailable,
				gin.H{"error": "端末の持ち主を確認できないため、この操作は実行できません"})
			return
		}
		if !ensureAgentInCallerTenant(c, agents, c.Param(param)) {
			c.Abort()
			return
		}
		c.Next()
	}
}

// ensureOwnedByCallerTenant is the rule itself, for anything whose row names
// its tenant: not found or another tenant's → 404 (the same answer, so the
// caller cannot probe other tenants' IDs), no owner written → allowed (a row
// shared by every tenant; ensureAgentInCallerTenant refuses this case for
// endpoints, which always have an owner), caller names no tenant → 400.
func ensureOwnedByCallerTenant(c *gin.Context, what string, owner func(context.Context) (string, bool, error)) bool {
	ownerTenant, found, err := owner(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": what + "の確認に失敗しました"})
		return false
	}
	if !found {
		c.JSON(http.StatusNotFound, gin.H{"error": what + "が見つかりません"})
		return false
	}
	if ownerTenant == "" {
		return true // 行に持ち主が書かれていない ＝ テナント分離の無い配備
	}

	tenantID, _ := c.Get("tenant_id")
	tid, _ := tenantID.(string)
	if tid == "" {
		// 誰として操作しているのか分かりません。**分からないことを
		// 「全テナントとして」と読み替えない**のがここの要点です。
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "テナントを特定できないため、この操作は実行できません。" +
				"APIキーではなくユーザートークンでお試しください",
			"tenant_missing": true,
		})
		return false
	}
	if tid != ownerTenant {
		c.JSON(http.StatusNotFound, gin.H{"error": what + "が見つかりません"})
		return false
	}
	return true
}

// Isolate sends an isolation command to the agent.
// POST /api/v1/agents/:id/isolate
func (h *AgentHandler) Isolate(c *gin.Context) {
	id := c.Param("id")
	// 送れないと分かっているなら、DB を隔離状態に書き換える前に断る。
	// 書いてから断ると「記録は隔離、実態は接続中」を自分で作ることになる。
	if h.Isolator == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error": "隔離の実行経路が構成されていません。端末はネットワークに接続されたままです",
			"id":    id,
		})
		return
	}

	if !h.ensureAgentInTenant(c, id) {
		return
	}

	var req struct {
		Reason string `json:"reason"`
	}
	if !OptionalBody(c, &req) {
		return
	}
	if req.Reason == "" {
		req.Reason = "手動隔離"
	}

	userID, _ := c.Get("user_id")
	by, _ := userID.(string)

	if err := h.Store.IsolateAgent(c.Request.Context(), id, req.Reason, by); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "エージェントの隔離に失敗しました"})
		return
	}

	// The dispatch error used to be discarded. When it failed, the database still
	// said "isolated", the audit trail still said "success", and the operator still
	// got 200 "エージェントを隔離しました" — while the endpoint was never told and
	// stayed on the network. A containment action that reports success without
	// happening is the most dangerous failure this API can have.
	// 記録・送出・結果の反映はすべて Gatekeeper が行う。手動隔離は
	// isolation.OriginManual なので、冷却期間・時間あたり上限・ドライランは
	// 適用されない（それらは誤検知が勝手に端末を止めることへの対策であって、
	// 押した人の判断を止めるためのものではない）。
	if _, err := h.Isolator.Isolate(c.Request.Context(), isolation.Request{
		AgentID:     id,
		Reason:      req.Reason,
		Origin:      isolation.OriginManual,
		TriggeredBy: by,
		Label:       "手動隔離",
	}); err != nil {
		slog.Error("隔離コマンドの送信に失敗しました", "agent", id, "error", err)
		// The agents row keeps isolated=true on purpose: it records the operator's
		// INTENT, and the heartbeat/self-healing path uses it to re-deliver. Rolling
		// it back here would discard the intent and leave nothing to retry from.
		// Say plainly that the two are out of step so nobody reads this as done.
		c.JSON(http.StatusBadGateway, gin.H{
			"error": "隔離を記録しましたが、エンドポイントへの指示に失敗しました。端末はまだネットワークに接続されています",
			"id":    id,
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "エージェントを隔離しました", "id": id})
}

// Unisolate restores normal network access for the agent.
// POST /api/v1/agents/:id/unisolate
func (h *AgentHandler) Unisolate(c *gin.Context) {
	id := c.Param("id")
	// 解除側も同じ。送れないなら DB を先に書き換えない。書いてしまうと
	// 「記録は解除済み、実態は隔離のまま」= 孤児化した隔離そのものになる。
	if h.Isolator == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error": "隔離解除の実行経路が構成されていません。端末は隔離されたままの可能性があります",
			"id":    id,
		})
		return
	}

	if !h.ensureAgentInTenant(c, id) {
		return
	}

	if err := h.Store.UnisolateAgent(c.Request.Context(), id); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "エージェントの隔離解除に失敗しました"})
		return
	}

	userID, _ := c.Get("user_id")
	by, _ := userID.(string)

	// Same discarded error as Isolate, and the inverse hazard: the database says the
	// endpoint is released while its firewall rules are still in place. That is the
	// orphaned-isolation shape — the host is unreachable and every console says it
	// is fine.
	if _, err := h.Isolator.Unisolate(c.Request.Context(), isolation.Request{
		AgentID:     id,
		Reason:      "手動隔離解除",
		Origin:      isolation.OriginManual,
		TriggeredBy: by,
		Label:       "手動隔離解除",
	}); err != nil {
		slog.Error("隔離解除コマンドの送信に失敗しました", "agent", id, "error", err)
		c.JSON(http.StatusBadGateway, gin.H{
			"error": "隔離解除を記録しましたが、エンドポイントへの指示に失敗しました。端末はまだ隔離されたままの可能性があります",
			"id":    id,
		})
		return
	}

	// **送れたことと効いたことは別** (#670)。ここで返せるのは「端末へ指示した」
	// まで。端末が止まっていれば、解除は次のハートビートで届くまで効かない
	// （2026-08-05 実測で 32 分）。効いたかどうかは、端末の報告で対応履歴の
	// 状態が「完了」に変わることで分かる。
	c.JSON(http.StatusOK, gin.H{
		"message": "隔離解除を端末へ指示しました。端末の次回疎通（通常 30 秒以内）で反映されます。反映されると対応履歴が「完了」になります",
		"id":      id,
		"applied": false,
	})
}

// GetProcesses returns process events for an agent (from the events table).
// GET /api/v1/agents/:id/processes
func (h *AgentHandler) GetProcesses(c *gin.Context) {
	id := c.Param("id")

	if h.Pool == nil {
		c.JSON(http.StatusOK, gin.H{"data": []interface{}{}, "total": 0})
		return
	}

	ctx := c.Request.Context()
	rows, err := h.Pool.Query(ctx, `
		SELECT event_id, time,
		       COALESCE(raw_data->>'pid', '')                                       AS pid,
		       COALESCE(raw_data->>'image_path', raw_data->>'process_name', '')    AS image,
		       COALESCE(raw_data->>'command_line', raw_data->>'cmdline', '')        AS cmdline,
		       COALESCE(raw_data->>'parent_image', '')                              AS parent_image,
		       COALESCE(raw_data->>'username', raw_data->>'user', '')               AS username,
		       -- ハッシュは sha256 / sha1 / md5 の個別キーで入ります。hashes という
		       -- まとめたキーは無く、この列は常に空でした。強い順に1つ選びます。
		       COALESCE(NULLIF(raw_data->>'sha256', ''),
		                NULLIF(raw_data->>'sha1', ''),
		                NULLIF(raw_data->>'md5', ''), '')                           AS hashes
		FROM events
		WHERE agent_id = $1 AND event_type = 'process'
		ORDER BY time DESC
		LIMIT 200`,
		id,
	)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "プロセス情報の取得に失敗しました"})
		return
	}
	defer rows.Close()

	type Process struct {
		ID          string    `json:"id"`
		Timestamp   time.Time `json:"timestamp"`
		PID         string    `json:"pid"`
		Image       string    `json:"image"`
		Cmdline     string    `json:"cmdline"`
		ParentImage string    `json:"parent_image"`
		Username    string    `json:"user"`
		Hashes      string    `json:"hashes"`
	}

	var processes []Process
	for rows.Next() {
		var p Process
		if err := rows.Scan(
			&p.ID, &p.Timestamp, &p.PID, &p.Image,
			&p.Cmdline, &p.ParentImage, &p.Username, &p.Hashes,
		); err != nil {
			continue
		}
		processes = append(processes, p)
	}
	if err := rows.Err(); err != nil {
		slog.Error("rows.Err: 結果の読み出しが途中で失敗しました", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "プロセス情報の取得に失敗しました"})
		return
	}

	if processes == nil {
		processes = []Process{}
	}

	c.JSON(http.StatusOK, gin.H{"data": processes, "total": len(processes)})
}

// GetProcessStats returns the latest per-process CPU/memory snapshot for an agent.
// GET /api/v1/agents/:id/process-stats
func (h *AgentHandler) GetProcessStats(c *gin.Context) {
	id := c.Param("id")
	ctx := c.Request.Context()

	if h.Pool == nil {
		c.JSON(http.StatusOK, gin.H{"data": []interface{}{}, "updated_at": nil})
		return
	}

	var rawData []byte
	var updatedAt time.Time
	err := h.Pool.QueryRow(ctx, `
		SELECT raw_data, time
		FROM events
		WHERE agent_id = $1::uuid AND event_type = 'process_stats'
		ORDER BY time DESC
		LIMIT 1`, id).Scan(&rawData, &updatedAt)
	if err != nil {
		ReadFailure(c, err, gin.H{"data": []interface{}{}, "updated_at": nil})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"data":       json.RawMessage(rawData),
		"updated_at": updatedAt,
	})
}

// TriggerScan dispatches a scan command to the agent.
// POST /api/v1/agents/:id/scan
func (h *AgentHandler) TriggerScan(c *gin.Context) {
	id := c.Param("id")
	if !h.ensureAgentInTenant(c, id) {
		return
	}

	var req struct {
		ScanType string `json:"scan_type"`
	}
	if !OptionalBody(c, &req) {
		return
	}
	if req.ScanType == "" {
		req.ScanType = "full"
	}

	userID, _ := c.Get("user_id")
	by, _ := userID.(string)

	if err := h.dispatchRecorded(c, id, "scan", by,
		map[string]string{"scan_type": req.ScanType},
		func(commandID string) error {
			return h.Commander.Scan(c.Request.Context(), id, req.ScanType, by, commandID)
		}); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "スキャンコマンドの送信に失敗しました"})
		return
	}

	c.JSON(http.StatusAccepted, gin.H{
		"message":   "スキャンコマンドを送信しました",
		"id":        id,
		"scan_type": req.ScanType,
		"queued_at": time.Now(),
	})
}

// TriggerScanCancel asks the agent to stop the in-flight scan.
// POST /api/v1/agents/:id/scan/cancel
func (h *AgentHandler) TriggerScanCancel(c *gin.Context) {
	id := c.Param("id")
	if !h.ensureAgentInTenant(c, id) {
		return
	}

	userID, _ := c.Get("user_id")
	by, _ := userID.(string)

	if err := h.dispatchRecorded(c, id, "scan_cancel", by, nil,
		func(commandID string) error {
			return h.Commander.ScanCancel(c.Request.Context(), id, by, commandID)
		}); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "スキャン停止コマンドの送信に失敗しました"})
		return
	}

	c.JSON(http.StatusAccepted, gin.H{
		"message":   "スキャン停止コマンドを送信しました",
		"id":        id,
		"queued_at": time.Now(),
	})
}

// severityForRule maps a YARA rule name to an alert severity (1-10 scale).
// Higher values indicate higher confidence / risk. Unknown rules fall back
// to 6 (medium-high). Add new entries here as the rule catalogue grows.
func severityForRule(rule string) int {
	switch rule {
	case "EICAR_Test":
		// EICAR is the industry-standard antivirus test string. A match is a
		// near-zero false-positive signal that something deliberately
		// triggered the detector — score it HIGH per the validation plan.
		return 8
	case "Malware_Test_Content":
		// Built-in placeholder rule that fires on any file containing the
		// literal string "malware_test_content" — useful for development /
		// pipeline testing but high false-positive risk on real binaries.
		return 6
	default:
		return 6
	}
}

// ReportScanResults receives YARA scan results from the agent (no JWT required).
// POST /api/v1/agents/:id/scan-results
func (h *AgentHandler) ReportScanResults(c *gin.Context) {
	agentID := c.Param("id")

	var req struct {
		Target  string `json:"target"`
		Scanned int    `json:"scanned"`
		Matched int    `json:"matched"`
		Matches []struct {
			File string `json:"file"`
			Rule string `json:"rule"`
			// Optional: agent ≥ v1.3.10 attaches the file's SHA-256 and size.
			// Older agents leave these empty/zero — the server still records
			// the bare match, just without IOC fingerprinting.
			SHA256 string `json:"sha256,omitempty"`
			Size   int64  `json:"size,omitempty"`
		} `json:"matches"`
		Cancelled bool `json:"cancelled,omitempty"`
		// 時間の上限で止めた走査（agent の manualScanBudget）。cancelled と一緒に
		// 来る。**走査していない範囲が残る**ので、一致 0 件を「何も無かった」と
		// 読ませないために分けて残す。古い agent は送らない。
		TimedOut    bool `json:"timed_out,omitempty"`
		DurationSec *int `json:"duration_sec,omitempty"`
		// agent の YARA 走査器が読み込んだ本数と、評価できずに読み込まなかった本数
		// （pe モジュール・for など）。**読み込まなかった本はその走査では調べていない。**
		// 古い agent は送らないので、ポインタで「送られなかった」を 0 と区別する。
		RulesLoaded  *int `json:"rules_loaded,omitempty"`
		RulesSkipped *int `json:"rules_skipped,omitempty"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "無効なリクエストです"})
		return
	}

	status := "success"
	if req.Matched > 0 {
		status = "warning"
	}
	if req.Cancelled {
		status = "cancelled"
	}

	details := map[string]interface{}{
		"target":    req.Target,
		"scanned":   req.Scanned,
		"matched":   req.Matched,
		"cancelled": req.Cancelled,
		"matches":   req.Matches,
	}
	if req.TimedOut {
		details["timed_out"] = true
	}
	if req.DurationSec != nil {
		details["duration_sec"] = *req.DurationSec
	}
	// 送られなかったものは 0 として残さない（「読み込まなかったルールは無い」と読めてしまう）。
	if req.RulesLoaded != nil {
		details["rules_loaded"] = req.RulesLoaded
	}
	if req.RulesSkipped != nil {
		details["rules_skipped"] = req.RulesSkipped
	}

	resultID := h.noteResponseAction(c, agentID, "scan_result", status, "agent", details)
	h.linkScanResult(c.Request.Context(), agentID, resultID, status, req.DurationSec)

	// 規則ごとのマッチ回数（/yara の「マッチ回数」）を進める。以前はここで
	// 数えておらず、画面の回数は常に 0 だった。1 ファイルに 1 回と数える。
	if h.YARAMatches != nil && len(req.Matches) > 0 {
		counts := make(map[string]int, len(req.Matches))
		for _, m := range req.Matches {
			if m.Rule != "" {
				counts[m.Rule]++
			}
		}
		if n, err := h.YARAMatches.RecordMatchesByName(c.Request.Context(), counts); err != nil {
			slog.Warn("YARA 規則のマッチ回数を記録できませんでした", "agent", agentID, "error", err)
		} else if n < len(counts) {
			// 表に無い名前（エージェントに直書きの規則など）は数えない。黙らずに残す。
			slog.Info("YARA 規則表に無い名前のマッチは回数に数えていません",
				"agent", agentID, "rules", len(counts), "counted", n)
		}
	}

	// Generate an alert when YARA matches were found, so the detection appears
	// in /alerts and the dashboard counters (not just the agent's response history).
	if req.Matched > 0 && h.Alerts != nil {
		rawEvent, _ := json.Marshal(details)
		title := fmt.Sprintf("YARAスキャン検知: %d件の一致 (%s)", req.Matched, req.Target)
		desc := fmt.Sprintf("対象: %s, スキャン数: %d, 一致数: %d", req.Target, req.Scanned, req.Matched)
		if req.TimedOut {
			// 途中までの結果。残りの範囲は調べていない。
			title += "（時間の上限で途中まで）"
			desc += "。時間の上限で止めたため、対象の一部は走査していません"
		}
		if len(req.Matches) > 0 {
			desc += fmt.Sprintf(" — 例: %s [%s]", req.Matches[0].File, req.Matches[0].Rule)
		}
		// Severity is driven by which YARA rule(s) matched. The validation plan
		// (docs/malware-validation-plan.md §10) requires EICAR detections to be
		// at least HIGH (>= 7) so they pass the "100% PASS" criterion.
		severity := 6 // medium baseline for generic test rules
		for _, m := range req.Matches {
			if s := severityForRule(m.Rule); s > severity {
				severity = s
			}
		}
		now := time.Now()
		alert := &store.StoredAlert{
			ID: uuid.NewString(),
			// YARA の規則名ごとの鍵にはしない（1 回の走査で複数の規則が当たる）。
			// どの規則かは説明文と raw_event に残る。
			RuleKey:     store.AlertRuleKeyForDetector("scan_result_yara"),
			AgentID:     agentID,
			Severity:    severity,
			Status:      "open",
			Title:       title,
			Description: &desc,
			RawEvent:    rawEvent,
			CreatedAt:   now,
			UpdatedAt:   now,
		}
		if err := h.Alerts.SaveAlert(c.Request.Context(), alert); err != nil {
			slog.Warn("scan_resultからalert作成に失敗しました", "agent", agentID, "error", err)
		}
	}

	c.JSON(http.StatusOK, gin.H{"message": "スキャン結果を受信しました"})
}

// scanResultLinker is satisfied by store.ResponseActionStore.
type scanResultLinker interface {
	LinkScanResult(ctx context.Context, agentID, resultID, status string, durationSec *int) (string, error)
}

// linkScanResult は届いた結果で、元の指示（scan）の行を閉じます。
//
// 結果は別の行（scan_result）に入るだけだったので、指示の行は結果が届いても
// 必ず期限切れで終わり、画面には 1 回のスキャンが 2 行で並んでいました。
func (h *AgentHandler) linkScanResult(ctx context.Context, agentID, resultID, status string, durationSec *int) {
	l, ok := h.ResponseActions.(scanResultLinker)
	if !ok || resultID == "" {
		return
	}
	scanID, err := l.LinkScanResult(ctx, agentID, resultID, status, durationSec)
	switch {
	case err != nil:
		metrics.BackgroundFailed("response_action_record", err,
			"スキャン結果を元の指示に結び付けられませんでした。指示の行は期限切れで終わります",
			"agent_id", agentID, "result_id", resultID)
	case scanID == "":
		slog.Info("スキャン結果に対応する指示の記録がありません", "agent_id", agentID, "result_id", resultID)
	}
}

// ReportQuarantineResult receives a quarantine completion report from the
// agent (no JWT required — same pattern as ReportScanResults). Persists to
// the quarantined_files table so the /quarantine UI can list and Restore.
// POST /api/v1/agents/:id/quarantine-result
func (h *AgentHandler) ReportQuarantineResult(c *gin.Context) {
	agentID := c.Param("id")

	var req struct {
		AlertID           string `json:"alert_id"`
		Path              string `json:"path" binding:"required"`
		FileSize          *int64 `json:"file_size"`
		MD5               string `json:"hash_md5"`
		SHA256            string `json:"hash_sha256"`
		AgentQuarantineID string `json:"quarantine_id"` // agent-local ID, needed for future Restore
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "pathが必要です"})
		return
	}

	if h.Quarantine == nil {
		c.JSON(http.StatusOK, gin.H{"message": "受信しました (永続化未構成)"})
		return
	}

	f, err := h.Quarantine.Record(c.Request.Context(), agentID, req.AlertID, req.Path, req.FileSize, req.MD5, req.SHA256, req.AgentQuarantineID)
	if err != nil {
		slog.Warn("agent検疫結果の保存に失敗しました", "agent", agentID, "path", req.Path, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "検疫レコードの保存に失敗しました"})
		return
	}

	c.JSON(http.StatusCreated, gin.H{"id": f.ID, "message": "検疫結果を記録しました"})
}

// GetResponseHistory returns response actions for an agent.
// GET /api/v1/agents/:id/response-history
func (h *AgentHandler) GetResponseHistory(c *gin.Context) {
	id := c.Param("id")
	if !h.ensureAgentInTenant(c, id) {
		return
	}
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	perPage, _ := strconv.Atoi(c.DefaultQuery("per_page", "20"))
	page, perPage, _ = clampPageParams(page, perPage, 20, 100)

	if h.ResponseActions == nil {
		c.JSON(http.StatusOK, gin.H{
			"data": []interface{}{}, "total": 0,
			"page": page, "per_page": perPage, "has_more": false,
		})
		return
	}

	actions, total, err := h.ResponseActions.List(c.Request.Context(), id, perPage, (page-1)*perPage)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "対応履歴の取得に失敗しました"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"data":     actions,
		"total":    total,
		"page":     page,
		"per_page": perPage,
		"has_more": (page * perPage) < total,
	})
}

// KillProcess sends a process termination command to an agent.
// POST /api/v1/agents/:id/kill-process
func (h *AgentHandler) KillProcess(c *gin.Context) {
	agentID := c.Param("id")
	if !h.ensureAgentInTenant(c, agentID) {
		return
	}

	var req struct {
		PID    uint32 `json:"pid" binding:"required"`
		Reason string `json:"reason"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "PIDが必要です"})
		return
	}
	if req.Reason == "" {
		req.Reason = "手動によるプロセス終了"
	}

	userID, _ := c.Get("user_id")
	by, _ := userID.(string)

	if err := h.dispatchRecorded(c, agentID, "kill_process", by,
		map[string]string{"pid": strconv.Itoa(int(req.PID)), "reason": req.Reason},
		func(commandID string) error {
			return h.Commander.KillProcess(c.Request.Context(), agentID, req.PID, req.Reason, commandID)
		}); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "プロセス終了コマンドの送信に失敗しました"})
		return
	}

	c.JSON(http.StatusAccepted, gin.H{
		"message": "プロセス終了コマンドを送信しました",
		"pid":     req.PID,
	})
}

// QuarantineFile sends a file quarantine command to an agent.
// POST /api/v1/agents/:id/quarantine-file
func (h *AgentHandler) QuarantineFile(c *gin.Context) {
	agentID := c.Param("id")
	if !h.ensureAgentInTenant(c, agentID) {
		return
	}

	var req struct {
		Path    string `json:"path" binding:"required"`
		AlertID string `json:"alert_id"`
		Reason  string `json:"reason"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "ファイルパスが必要です"})
		return
	}

	userID, _ := c.Get("user_id")
	by, _ := userID.(string)

	if err := h.dispatchRecorded(c, agentID, "quarantine_file", by,
		map[string]string{"path": req.Path, "alert_id": req.AlertID},
		func(commandID string) error {
			return h.Commander.QuarantineFile(c.Request.Context(), agentID, req.Path, req.AlertID, commandID)
		}); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "ファイル隔離コマンドの送信に失敗しました"})
		return
	}

	c.JSON(http.StatusAccepted, gin.H{
		"message": "ファイル隔離コマンドを送信しました",
		"path":    req.Path,
	})
}

// RestoreFile sends a file restore command to an agent.
// POST /api/v1/agents/:id/restore-file
func (h *AgentHandler) RestoreFile(c *gin.Context) {
	agentID := c.Param("id")
	if !h.ensureAgentInTenant(c, agentID) {
		return
	}

	var req struct {
		QuarantineID string `json:"quarantine_id" binding:"required"`
		RestorePath  string `json:"restore_path"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "quarantine_id が必要です"})
		return
	}

	userID, _ := c.Get("user_id")
	by, _ := userID.(string)

	if err := h.dispatchRecorded(c, agentID, "restore_file", by,
		map[string]string{"quarantine_id": req.QuarantineID, "restore_path": req.RestorePath},
		func(commandID string) error {
			return h.Commander.RestoreFile(c.Request.Context(), agentID, req.QuarantineID, req.RestorePath, commandID)
		}); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "ファイル復元コマンドの送信に失敗しました"})
		return
	}

	c.JSON(http.StatusAccepted, gin.H{
		"message":       "ファイル復元コマンドを送信しました",
		"quarantine_id": req.QuarantineID,
	})
}

// ownsGroup applies ensureOwnedByCallerTenant to an agent group. Groups carry
// a tenant since migration 495; before that they were shared by every tenant.
func (h *AgentHandler) ownsGroup(c *gin.Context, groupID string) bool {
	return ensureOwnedByCallerTenant(c, "グループ", func(ctx context.Context) (string, bool, error) {
		return h.Store.GroupTenant(ctx, groupID)
	})
}

// ListGroups returns the caller's tenant's agent groups.
// GET /api/v1/groups
func (h *AgentHandler) ListGroups(c *gin.Context) {
	groups, err := h.Store.ListGroups(c.Request.Context(), tenantOf(c))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "グループ一覧の取得に失敗しました"})
		return
	}
	if groups == nil {
		groups = []*store.AgentGroup{}
	}
	c.JSON(http.StatusOK, gin.H{"data": groups, "total": len(groups)})
}

// GetGroup returns a single group with its member agents.
// GET /api/v1/groups/:id
func (h *AgentHandler) GetGroup(c *gin.Context) {
	id := c.Param("id")
	ctx := c.Request.Context()
	if !h.ownsGroup(c, id) {
		return
	}

	groups, err := h.Store.ListGroups(ctx, tenantOf(c))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "グループの取得に失敗しました"})
		return
	}
	var grp interface{}
	for _, g := range groups {
		if g.ID == id {
			grp = g
			break
		}
	}
	if grp == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "グループが見つかりません"})
		return
	}

	members, _, err := h.Store.ListAgents(ctx, store.AgentFilter{GroupID: id, TenantID: tenantOf(c), Limit: 1000})
	if err != nil {
		// 以前は members = nil で先へ進んでいました。グループ詳細が
		// 「所属端末なし」に見えます。空のグループと区別が付きません。
		slog.Error("agents: グループの所属端末を取得できませんでした", "group", id, "error", err)
		ReadFailure(c, err, gin.H{"group": grp, "members": []any{}})
		return
	}

	type memberRow struct {
		AgentID   string `json:"agent_id"`
		Hostname  string `json:"hostname"`
		IPAddress string `json:"ip_address"`
		OS        string `json:"os"`
		Status    string `json:"status"`
	}
	rows := make([]memberRow, 0, len(members))
	for _, a := range members {
		ip := ""
		if len(a.IPAddresses) > 0 {
			ip = a.IPAddresses[0]
		}
		rows = append(rows, memberRow{
			AgentID:   a.ID,
			Hostname:  a.Hostname,
			IPAddress: ip,
			OS:        a.OSType + " " + a.OSVersion,
			Status:    a.Status,
		})
	}

	c.JSON(http.StatusOK, gin.H{
		"id":       id,
		"members":  rows,
		"policies": []struct{}{},
		"alerts":   []struct{}{},
		"stats":    gin.H{"alert_trend": []int{0, 0, 0, 0, 0, 0, 0}, "online_count": 0, "offline_count": 0},
	})
}

// CreateGroup creates a new agent group.
// POST /api/v1/groups
func (h *AgentHandler) CreateGroup(c *gin.Context) {
	var req struct {
		Name        string `json:"name" binding:"required"`
		Description string `json:"description"`
		Color       string `json:"color"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "グループ名が必要です"})
		return
	}
	if !validGroupColor(req.Color) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "color は #rrggbb の形で指定してください"})
		return
	}

	group, err := h.Store.CreateGroup(c.Request.Context(), tenantOf(c), req.Name, req.Description)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "グループの作成に失敗しました"})
		return
	}
	// 色は別に書きます（migration 547）。以前は受ける列が無く、選んだ色は捨てられていた。
	if req.Color != "" {
		if err := h.Store.SetGroupColor(c.Request.Context(), group.ID, req.Color); err != nil {
			// 作りかけを残さない（残すと同じ名前で作り直せない）
			if derr := h.Store.DeleteGroup(c.Request.Context(), group.ID); derr != nil {
				slog.Warn("色の保存に失敗したグループを消せませんでした", "id", group.ID, "error", derr)
			}
			c.JSON(http.StatusInternalServerError, gin.H{"error": "グループの作成に失敗しました（色を保存できませんでした）"})
			return
		}
		group.Color = req.Color
	}
	c.JSON(http.StatusCreated, group)
}

// UpdateGroup updates an agent group.
// PUT /api/v1/groups/:id
func (h *AgentHandler) UpdateGroup(c *gin.Context) {
	id := c.Param("id")
	var req struct {
		Name        string  `json:"name"`
		Description string  `json:"description"`
		Color       *string `json:"color"` // 送らなければ今の色のまま。"" で選んでいない状態に戻す
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "無効なリクエストです"})
		return
	}
	if req.Color != nil && !validGroupColor(*req.Color) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "color は #rrggbb の形で指定してください"})
		return
	}
	if !h.ownsGroup(c, id) {
		return
	}
	// 色だけを変える要求（名前も説明も無い）で名前を空にしない。
	if req.Name != "" || req.Description != "" || req.Color == nil {
		if err := h.Store.UpdateGroup(c.Request.Context(), id, req.Name, req.Description); err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
			return
		}
	}
	if req.Color != nil {
		if err := h.Store.SetGroupColor(c.Request.Context(), id, *req.Color); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "グループの色の保存に失敗しました"})
			return
		}
	}
	resp := gin.H{"id": id, "name": req.Name, "description": req.Description}
	if req.Color != nil {
		resp["color"] = *req.Color
	}
	c.JSON(http.StatusOK, resp)
}

// DeleteGroup deletes an agent group.
// DELETE /api/v1/groups/:id
func (h *AgentHandler) DeleteGroup(c *gin.Context) {
	id := c.Param("id")
	if !h.ownsGroup(c, id) {
		return
	}
	if err := h.Store.DeleteGroup(c.Request.Context(), id); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "グループの削除に失敗しました"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": "グループを削除しました", "id": id})
}

// RiskScore calculates a risk score for an endpoint based on open alerts and vulnerabilities.
// GET /api/v1/agents/:id/risk-score
func (h *AgentHandler) RiskScore(c *gin.Context) {
	agentID := c.Param("id")
	if h.Pool == nil {
		c.JSON(http.StatusOK, gin.H{"score": 0, "level": "unknown"})
		return
	}
	ctx := c.Request.Context()

	type riskData struct {
		AlertCritical int
		AlertHigh     int
		AlertMedium   int
		VulnCritical  int
		VulnHigh      int
		IsIsolated    bool
	}
	var rd riskData

	// Alert counts (open/investigating)
	rows, err := h.Pool.Query(ctx, `
		SELECT
		  COUNT(*) FILTER (WHERE severity >= 9)                  AS crit_alerts,
		  COUNT(*) FILTER (WHERE severity >= 7 AND severity < 9) AS high_alerts,
		  COUNT(*) FILTER (WHERE severity >= 4 AND severity < 7) AS med_alerts
		FROM alerts
		WHERE agent_id = $1::uuid
		  AND status IN ('open','investigating')`, agentID)
	// **読めなかった 0 は、この端末のリスクスコアを静かに下げます。**
	// 片方は `slog.Warn` 止まり、片方は `_ =` でした —— どちらも
	// 「危険なものは無い」と読める画面になります。
	var alertScanErr error
	if err == nil {
		if rows.Next() {
			alertScanErr = rows.Scan(&rd.AlertCritical, &rd.AlertHigh, &rd.AlertMedium)
		}
		rows.Close()
	}
	if !ReadOK(c, alertScanErr) {
		return
	}

	// Vulnerability counts (open)
	rows2, err := h.Pool.Query(ctx, `
		SELECT
		  COUNT(*) FILTER (WHERE severity='critical') AS crit_vulns,
		  COUNT(*) FILTER (WHERE severity='high')     AS high_vulns
		FROM vulnerabilities
		WHERE agent_id = $1::uuid AND status='open'`, agentID)
	var vulnScanErr error
	if err == nil {
		if rows2.Next() {
			vulnScanErr = rows2.Scan(&rd.VulnCritical, &rd.VulnHigh)
		}
		rows2.Close()
	}
	if !ReadOK(c, vulnScanErr) {
		return
	}

	// Isolation status
	if !ReadOK(c, h.Pool.QueryRow(ctx,
		"SELECT isolation_status='isolated' FROM agents WHERE id=$1::uuid", agentID,
	).Scan(&rd.IsIsolated)) {
		return
	}

	// Score calculation (max 100)
	score := 0
	score += rd.AlertCritical * 25
	score += rd.AlertHigh * 15
	score += rd.AlertMedium * 5
	score += rd.VulnCritical * 20
	score += rd.VulnHigh * 10
	if score > 100 {
		score = 100
	}

	level := "low"
	switch {
	case score >= 75:
		level = "critical"
	case score >= 50:
		level = "high"
	case score >= 25:
		level = "medium"
	}

	c.JSON(http.StatusOK, gin.H{
		"score":          score,
		"level":          level,
		"alert_critical": rd.AlertCritical,
		"alert_high":     rd.AlertHigh,
		"alert_medium":   rd.AlertMedium,
		"vuln_critical":  rd.VulnCritical,
		"vuln_high":      rd.VulnHigh,
		"is_isolated":    rd.IsIsolated,
	})
}

// RiskScores returns risk scores for all agents (used by dashboard/list views).
// GET /api/v1/agents/risk-scores
func (h *AgentHandler) RiskScores(c *gin.Context) {
	if h.Pool == nil {
		c.JSON(http.StatusOK, gin.H{"data": []interface{}{}})
		return
	}
	rows, err := h.Pool.Query(c.Request.Context(), `
		-- ★**alerts と vulnerabilities を同じ FROM に LEFT JOIN しないこと。**
		-- 両方とも端末に対して多なので同じ agent_id で掛け合わさり、端末ごとに
		-- 「アラート数 × 脆弱性数」の行が出る。件数は相手の行数ぶん水増しされ、
		-- 遅さは桁で変わる（検証 EC2 の実測: 掛け算のまま 120 秒で打ち切り、
		-- 分けて集計すると 107ms。実数は 1 台で 682,078 × 664 = 4.5 億行）。
		WITH alert_counts AS (
			SELECT agent_id,
			       COUNT(*) FILTER (WHERE severity >= 9)                        AS crit,
			       COUNT(*) FILTER (WHERE severity >= 7 AND severity < 9)       AS high,
			       COUNT(*) FILTER (WHERE severity >= 7)                        AS high_or_above
			FROM alerts
			WHERE status IN ('open','investigating')
			GROUP BY agent_id
		), vuln_counts AS (
			SELECT agent_id,
			       COUNT(*) FILTER (WHERE severity = 'critical') AS vcrit,
			       COUNT(*) FILTER (WHERE severity = 'high')     AS vhigh
			FROM vulnerabilities
			WHERE status = 'open'
			GROUP BY agent_id
		)
		SELECT
		  a.id::text,
		  a.hostname,
		  COALESCE(ac.crit,0)  AS crit,
		  COALESCE(ac.high,0)  AS high,
		  COALESCE(vc.vcrit,0) AS vcrit,
		  COALESCE(vc.vhigh,0) AS vhigh
		FROM agents a
		LEFT JOIN alert_counts ac ON ac.agent_id = a.id
		LEFT JOIN vuln_counts  vc ON vc.agent_id = a.id
		-- ★退役端末を一覧に並べない。アラートの側は端末ごとに正しく
		-- 数えているが、**駆動表の agents を絞らないと退役端末が並ぶ**。
		-- 実測 (2026-11-22、検証 EC2): 退役 6 台に open が 10,002 件あり、
		-- 上位 20 件が退役端末で埋まりうる。
		--
		-- ★**括弧が要る。** 下は OR なので AND を素で足すと
		-- 「退役でない AND 高>0」OR「脆弱>0」になり、2 つめの枝から入る。
		WHERE a.`+agentstatus.NotGoneSQL+`
		  AND (COALESCE(ac.high_or_above,0) > 0
		   OR COALESCE(vc.vcrit,0) + COALESCE(vc.vhigh,0) > 0)
		ORDER BY (COALESCE(ac.crit,0)  * 25 +
		          COALESCE(ac.high,0)  * 15 +
		          COALESCE(vc.vcrit,0) * 20 +
		          COALESCE(vc.vhigh,0) * 10) DESC
		LIMIT 20`)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "リスクスコアの取得に失敗しました"})
		return
	}
	defer rows.Close()

	type agentRisk struct {
		ID       string `json:"id"`
		Hostname string `json:"hostname"`
		Score    int    `json:"score"`
		Level    string `json:"level"`
	}
	var result []agentRisk
	for rows.Next() {
		var r agentRisk
		var crit, high, vcrit, vhigh int
		if err := rows.Scan(&r.ID, &r.Hostname, &crit, &high, &vcrit, &vhigh); err != nil {
			continue
		}
		score := crit*25 + high*15 + vcrit*20 + vhigh*10
		if score > 100 {
			score = 100
		}
		r.Score = score
		switch {
		case score >= 75:
			r.Level = "critical"
		case score >= 50:
			r.Level = "high"
		case score >= 25:
			r.Level = "medium"
		default:
			r.Level = "low"
		}
		result = append(result, r)
	}
	if err := rows.Err(); err != nil {
		slog.Error("rows.Err: 結果の読み出しが途中で失敗しました", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "リスクスコアの取得に失敗しました"})
		return
	}
	if result == nil {
		result = []agentRisk{}
	}
	c.JSON(http.StatusOK, gin.H{"data": result})
}

// ProcessTree returns historical process events for an agent to build a process tree.
// GET /api/v1/agents/:id/process-tree?hours=4
func (h *AgentHandler) ProcessTree(c *gin.Context) {
	agentID := c.Param("id")
	hours, _ := strconv.Atoi(c.DefaultQuery("hours", "4"))
	if hours < 1 || hours > 168 {
		hours = 4
	}

	if h.Pool == nil {
		c.JSON(http.StatusOK, gin.H{"processes": []interface{}{}})
		return
	}

	rows, err := h.Pool.Query(c.Request.Context(), `
		SELECT
		  event_id::text,
		  COALESCE(raw_data->>'pid','0')                                         AS pid,
		  COALESCE(raw_data->>'ppid','0')                                        AS ppid,
		  COALESCE(raw_data->>'image_path', raw_data->>'process_name', '')       AS image,
		  COALESCE(raw_data->>'command_line', raw_data->>'cmdline', '')           AS cmdline,
		  COALESCE(raw_data->>'username', raw_data->>'user', '')                  AS username,
		  COALESCE(raw_data->>'parent_image','')                                  AS parent_image,
		  time
		FROM events
		WHERE agent_id = $1::uuid
		  AND event_type = 'process'
		  AND time >= NOW() - ($2 * INTERVAL '1 hour')
		ORDER BY time ASC
		LIMIT 500`,
		agentID, hours)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "プロセスツリーの取得に失敗しました"})
		return
	}
	defer rows.Close()

	type ProcessNode struct {
		ID          string    `json:"id"`
		PID         string    `json:"pid"`
		PPID        string    `json:"ppid"`
		Image       string    `json:"image"`
		Cmdline     string    `json:"cmdline"`
		Username    string    `json:"username"`
		ParentImage string    `json:"parent_image"`
		Timestamp   time.Time `json:"timestamp"`
	}
	var processes []ProcessNode
	for rows.Next() {
		var p ProcessNode
		if err := rows.Scan(
			&p.ID, &p.PID, &p.PPID, &p.Image,
			&p.Cmdline, &p.Username, &p.ParentImage, &p.Timestamp,
		); err == nil {
			processes = append(processes, p)
		}
	}
	if err := rows.Err(); err != nil {
		slog.Error("rows.Err: 結果の読み出しが途中で失敗しました", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "プロセスツリーの取得に失敗しました"})
		return
	}
	if processes == nil {
		processes = []ProcessNode{}
	}
	c.JSON(http.StatusOK, gin.H{"processes": processes, "total": len(processes)})
}

// ProtectionSummary returns the fleet's kernel-protection (eBPF LSM) readiness
// breakdown by reported protection_mode (enforce/observe/poll/unreported).
// GET /api/v1/agents-protection-summary
func (h *AgentHandler) ProtectionSummary(c *gin.Context) {
	// One GROUP BY (os, mode) scan; the fleet-wide by_mode totals are the per-OS
	// breakdown folded down — no need for a second ProtectionModeSummary scan.
	byOS, err := h.Store.ProtectionModeByOS(c.Request.Context())
	if err != nil {
		slog.Warn("protection summary failed", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "保護モード集計の取得に失敗しました"})
		return
	}
	summary := map[string]int{}
	total := 0
	for _, modes := range byOS {
		for mode, n := range modes {
			summary[mode] += n
			total += n
		}
	}
	enforcePct := 0
	if total > 0 {
		enforcePct = summary["enforce"] * 100 / total
	}

	// Effective collection mode alongside capability. Reported best-effort: a
	// failure here must not blank the protection summary, which is the primary
	// payload, so the telemetry fields are simply omitted on error.
	telemetryByOS, err := h.Store.TelemetryModeByOS(c.Request.Context())
	if err != nil {
		slog.Warn("telemetry summary failed", "error", err)
		c.JSON(http.StatusOK, gin.H{
			"by_mode":           summary,
			"by_os":             byOS,
			"total":             total,
			"enforce_ready_pct": enforcePct,
		})
		return
	}
	telemetrySummary := map[string]int{}
	telemetryTotal := 0
	for _, modes := range telemetryByOS {
		for mode, n := range modes {
			telemetrySummary[mode] += n
			telemetryTotal += n
		}
	}
	// Denominator is agents that actually reported a mode: Windows/macOS agents
	// do not, and counting them as "not on eBPF" would understate the Linux fleet
	// it is measuring.
	ebpfReported := telemetryTotal - telemetrySummary["unreported"]
	ebpfPct := 0
	if ebpfReported > 0 {
		ebpfPct = telemetrySummary["ebpf"] * 100 / ebpfReported
	}

	c.JSON(http.StatusOK, gin.H{
		"by_mode":           summary, // {enforce, observe, poll, unreported}
		"by_os":             byOS,    // {os_type: {mode: count}} (Linux/Windows/darwin)
		"total":             total,
		"enforce_ready_pct": enforcePct, // % of fleet doing in-kernel prevention

		// Effective collection mechanism — what agents are actually running on, as
		// opposed to what their hosts are capable of above.
		"telemetry_by_mode":  telemetrySummary, // {ebpf, poll, off, unreported}
		"telemetry_by_os":    telemetryByOS,    // {os_type: {mode: count}}
		"ebpf_effective_pct": ebpfPct,          // % of reporting agents actually on eBPF
	})
}

// AnomalyBoard returns the most behaviorally-anomalous agents by UEBA/Isolation-
// Forest score (alerts.anomaly_score, last 7 days). GET /api/v1/agents-anomaly-board
func (h *AgentHandler) AnomalyBoard(c *gin.Context) {
	board, err := h.Store.AnomalousAgentsBoard(c.Request.Context(), 10)
	if err != nil {
		slog.Warn("anomaly board failed", "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "異常スコアボードの取得に失敗しました"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"agents": board, "total": len(board)})
}

// Heartbeat receives an HTTP heartbeat from an agent, updating last_seen and
// resolving any open offline/health alerts for that agent.
// POST /api/v1/agents/:id/heartbeat
//
// Body (optional JSON):
//
//	{ "hostname": "DESKTOP-SQB1AJO", "ip_addresses": ["192.168.1.10"] }

// agentTokenReissueAfter is how long a heartbeat-issued REST token may go
// unpresented before the next unauthenticated heartbeat replaces it.
//
// 正規の端末は発行の次のハートビート（数十秒後）で提示するので、これを
// 越えて提示されない秘密値は、受け取れない版の端末が捨てたものです。
// 短くすると、発行から初回提示までの間に別の未認証の呼び出しが入れ替えて
// しまう窓が開き、長くすると、上がった端末が秘密値を持つまでが遅れます。
const agentTokenReissueAfter = time.Hour

// advertiseRuleBundleVersion puts the distributed rule-bundle version into a
// heartbeat response, or leaves the field out entirely.
//
// **空のときは欄ごと出さない。** 端末が空文字を「いまの版」として覚えると、
// 次に本物が来たときの比較が狂います。「配布が無い」と「版が空」は
// 別のことです。
//
// 版の出どころは**配布の口と同じ実体**で、配れない物の版は名乗りません
// （AgentRulesHandler.PublishedVersion）。
func advertiseRuleBundleVersion(resp gin.H, p publishedRuleVersions) {
	if resp == nil || p == nil {
		return
	}
	if v := p.PublishedVersion(); v != "" {
		resp["rule_bundle_version"] = v
	}
}

func (h *AgentHandler) Heartbeat(c *gin.Context) {
	agentID := c.Param("id")
	ctx := c.Request.Context()

	var body struct {
		Hostname       string   `json:"hostname"`
		IPAddresses    []string `json:"ip_addresses"`
		AgentVersion   string   `json:"agent_version"`
		OSVersion      string   `json:"os_version"`
		OSType         string   `json:"os_type"`
		Status         string   `json:"status"`          // "online"|"isolated"|"error" reported by agent
		ProtectionMode string   `json:"protection_mode"` // "enforce"|"observe"|"poll" kernel-protection tier (host capability)
		TelemetryMode  string   `json:"telemetry_mode"`  // "ebpf"|"poll"|"off" mechanism actually collecting
		// TelemetryDetail explains the mode per sensor, e.g.
		// "file=poll(eBPF非対応) network=ebpf process=ebpf".
		TelemetryDetail string `json:"telemetry_detail"`
		// メトリクス。nil は「測れていない」（0 ＝アイドルとは別）。
		CPUUsage      *float64 `json:"cpu_usage"`
		MemoryUsageMB *float64 `json:"memory_usage_mb"`
		TotalMemoryMB *float64 `json:"total_memory_mb"`
		// エージェント**自身の**メモリ上限の状態（P5-45）。gRPC の
		// x-mem-* と同じ 3 つ。どれかが無ければ報告なしとして扱う。
		MemLimitMB            *uint64 `json:"mem_limit_mb"`
		MemOverLimitS         *uint64 `json:"mem_over_limit_s"`
		MemOverLimitSustained *bool   `json:"mem_over_limit_sustained"`
		// 端末が適用したルールバンドルの版（台帳 P4-21）。gRPC の
		// x-rule-bundle-version と同じもの。申告しない版は欄ごと送らない。
		RuleBundleVersion string `json:"rule_bundle_version"`
	}
	// Body is optional — ignore parse errors.
	_ = c.ShouldBindJSON(&body)

	// uninstall guard は **行を書く前に** 引きます。
	//
	// guard は端末の行のテナントから引き、「行が無い相手には渡さない」を
	// 防御にしています（GuardMaterialForHeartbeat）。ところが下の
	// UpdateLastSeen は INSERT ... ON CONFLICT で、**行が無ければ作ります。**
	// 後で引くと、たった今このリクエストが作った行（既定テナント）から
	// 引けてしまい、初見の ID にも既定テナントの salt と digest が渡って
	// いました。このルートは認証していないので、その相手は誰でもあり得ます。
	//
	// 順序だけでは「初見の 1 回目」しか塞がりません。同じ ID で 2 回送れば、
	// 2 回目は 1 回目が作った行から引けます。そこで **秘密値を示した端末に
	// だけ** 渡します（apimw.AgentRESTAuth）。移行モードで秘密値を持たない
	// 端末は、下で秘密値を受け取り、次のハートビートから guard を受け取ります。
	authenticated := apimw.AgentAuthenticated(c)
	var guard map[string]any
	if authenticated && h.UninstallGuardProvider != nil {
		guard = h.UninstallGuardProvider(c)
	}

	// Update last_seen, status = online, hostname, IP addresses, versions.
	//
	// **未認証の要求からは身元の値を受け取りません。** 移行モードは、秘密値を
	// まだ持たない端末（と、発行済みでも一度も提示できていない端末）を通します。
	// そこで本文の hostname / 版 / OS / IP をそのまま書くと、**届く者は誰でも
	// 既存の端末の行を書き換えられます**（`hostname=spoofed-host`,
	// `agent_version=9.9.9` を実際に書けた。agent_heartbeat_unauth_test.go）。
	//
	// 空で渡すと UpdateLastSeen は現在値を保ち、`last_seen` と `status` だけを
	// 進めます。**生きていることは認証なしでも分かる**（それはなりすましでも
	// 「誰かが届いた」以上を主張しない）一方、端末が何者かを名乗るには
	// 秘密値が要る、という切り分けです。
	hostname, ips := body.Hostname, body.IPAddresses
	agentVersion, osVersion, osType := body.AgentVersion, body.OSVersion, body.OSType
	if !authenticated {
		if hostname != "" || agentVersion != "" || osVersion != "" || osType != "" || len(ips) > 0 {
			slog.Warn("HTTP heartbeat: 未認証の要求が申告した身元の値を無視しました",
				"agent_id", agentID, "hostname", hostname, "agent_version", agentVersion,
				"ip", c.ClientIP())
		}
		// **捨てる前に、版だけは「未検証の申告」として残す**（migration 519）。
		//
		// 信用はしません（agent_version は書き換えません）。残すのは、捨てた
		// ことによって **画面の版が実体と食い違ったまま誰にも分からなくなる**
		// のを防ぐためです。2026-10-06、WIN-ENDPOINT-01 は 1.4.25 を稼働して
		// いたのに画面は 1.4.21 で、WARN が 90 分で 182 回出ていただけでした。
		//
		// 書けなくても続けます —— 認証の判断には関係しないので、記録の失敗で
		// ハートビートを落とす理由がありません。
		if agentVersion != "" {
			if err := h.Store.RecordClaimedAgentVersion(ctx, agentID, agentVersion); err != nil {
				slog.Warn("HTTP heartbeat: 申告された版を記録できませんでした",
					"agent_id", agentID, "error", err)
			}
		}
		hostname, ips, agentVersion, osVersion, osType = "", nil, "", "", ""
	}
	if err := h.Store.UpdateLastSeen(ctx, agentID, hostname, ips, agentVersion, osVersion, osType); err != nil {
		slog.Warn("HTTP heartbeat: UpdateLastSeen failed", "agent_id", agentID, "error", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "heartbeat update failed"})
		return
	}

	// Record the reported kernel-protection tier (best-effort; non-fatal).
	if err := h.Store.UpdateProtectionMode(ctx, agentID, body.ProtectionMode); err != nil {
		slog.Warn("HTTP heartbeat: UpdateProtectionMode failed", "agent_id", agentID, "error", err)
	}

	// Record the effective collection mechanism (best-effort; non-fatal). Separate
	// from protection mode so a capable-but-degraded endpoint is visible.
	if err := h.Store.UpdateTelemetryMode(ctx, agentID, body.TelemetryMode, body.TelemetryDetail); err != nil {
		slog.Warn("HTTP heartbeat: UpdateTelemetryMode failed", "agent_id", agentID, "error", err)
	}

	// メトリクスは**認証済みの要求からだけ**書く。
	//
	// 以前この経路はメトリクスを受け取らず、gRPC のハートビートが失敗して
	// REST に落ちた端末の cpu_usage は古い値のまま止まった（Windows 2 台、
	// 古い 100% で毎時ヘルス警告。2026-10-21）。未認証の値を書くと、届く者は
	// 誰でも他の端末の CPU/メモリを書き換えてヘルス警告を鳴らす・止めることが
	// できるので、身元の値と同じく捨てる。
	if authenticated && (body.CPUUsage != nil || body.MemoryUsageMB != nil || body.TotalMemoryMB != nil) {
		if err := h.Store.UpdateMetrics(ctx, agentID, body.CPUUsage, body.MemoryUsageMB, body.TotalMemoryMB); err != nil {
			slog.Warn("HTTP heartbeat: UpdateMetrics failed", "agent_id", agentID, "error", err)
		}
	}
	// 自身のメモリ上限の状態も同じ理由で認証済みの要求からだけ書く ——
	// 未認証の値を書けると、届く者は誰でも他の端末の警報を鳴らす・止められる。
	if authenticated && body.MemLimitMB != nil && body.MemOverLimitS != nil && body.MemOverLimitSustained != nil {
		if err := h.Store.UpdateSelfMemory(ctx, agentID, &store.AgentSelfMemory{
			LimitMB:    *body.MemLimitMB,
			OverLimitS: *body.MemOverLimitS,
			Sustained:  *body.MemOverLimitSustained,
		}); err != nil {
			slog.Warn("HTTP heartbeat: UpdateSelfMemory failed", "agent_id", agentID, "error", err)
		}
	}

	// 適用済みのルールバンドルの版も**認証済みの要求からだけ**書く。
	// 未認証の値を書けると、届く者は誰でも他の端末を「届いた」に見せられる
	// （画面はこの列で、一式が届いていない端末を出す）。空は書かない。
	if authenticated && body.RuleBundleVersion != "" {
		if err := h.Store.UpdateRuleBundleVersion(ctx, agentID, body.RuleBundleVersion); err != nil {
			slog.Warn("HTTP heartbeat: UpdateRuleBundleVersion failed", "agent_id", agentID, "error", err)
		}
	}

	// Resolve open offline / health alerts for this agent.
	//
	// **落ちると、戻ってきた端末のオフラインアラートが開いたまま
	// 残ります** —— 対応する人には「まだ落ちている」に見えます。
	// ハートビートの応答に載せるものではないので、件数に出します。
	if err := h.Store.ResolveAgentOfflineAlerts(ctx, agentID); err != nil {
		metrics.BackgroundFailed("agent_heartbeat", err,
			"復帰した端末のオフラインアラートを解決できませんでした",
			"agent_id", agentID)
	}

	// Reconcile isolation state in **both** directions.
	//
	// 巻き戻しは片側しかありませんでした —— 端末が「まだ隔離中」で DB が
	// 解除済みなら解除させる、その一方向だけです。**逆が無いので、
	// 隔離コマンドが端末に届かなかったとき、その端末は二度と隔離
	// されませんでした**（DB も画面も「隔離済み」のまま）。
	//
	// 対称にすると、**DB が唯一の真実**になります。指示の送信は速い経路で、
	// 届かなければ次のハートビート（30 秒）が直します。
	shouldIsolate, shouldUnisolate := false, false
	if agent, err := h.Store.GetAgentByID(ctx, agentID); err == nil {
		shouldIsolate, shouldUnisolate = reconcileIsolation(agent.Status, body.Status)
		if shouldIsolate {
			slog.Warn("ハートビート経由の隔離指示を送信", "agent_id", agentID)
		}
		if shouldUnisolate {
			slog.Info("ハートビート経由の隔離解除指示を送信", "agent_id", agentID)
		}
		// 端末の報告が操作と一致した → 送出済みの隔離／解除が実機で効いた (#670)。
		if !shouldIsolate && !shouldUnisolate {
			h.confirmObservedContainment(ctx, agentID, body.Status)
		}
	}

	resp := gin.H{
		"ok":               true,
		"should_isolate":   shouldIsolate,
		"should_unisolate": shouldUnisolate,
	}

	// 配られているルールバンドルの版を知らせる（設計 3-3-1 の「定期確認」）。
	//
	// **これが取りこぼしの受け皿です。** 公開時のファンアウトだけだと、
	// 積んだときに居なかった端末は永久に古いままになります
	// （台帳 issue_isolate_not_delivered と同じ形）。
	//
	// 空のときは欄ごと出しません。**「版は空」と「配布は無い」を
	// 区別できない形にしない** —— 端末が空文字を版として覚えると、
	// 次に本物が来たときの比較が狂います。
	advertiseRuleBundleVersion(resp, h.RuleVersions)

	// 移行モード: まだ秘密値を持たない端末に発行します。
	//
	// 発行は「秘密値が NULL の行」と「発行から agentTokenReissueAfter 以上
	// 一度も提示されていない行」にしか効きません。後者は、受け取れない古い版
	// のときに発行され、捨てられた秘密値です（2026-10-06、1.4.25 に上がった
	// 端末が二度と受け取れなかった）。**一度でも提示された秘密値は入れ替えない**
	// ので、使っている端末から未認証の呼び出しが奪うことはできません。
	// **最初に受け取った者が本物とは限りません**（先に届いた攻撃者が取れば、
	// 本物の端末は以後 401 になり、それで気づけます）。閉じるのは enforce です。
	// enforce ではここに未認証で到達しません。
	if !authenticated {
		token, err := h.Store.IssueAgentRESTTokenUnlessUsed(ctx, agentID, agentTokenReissueAfter)
		if err != nil {
			slog.Warn("HTTP heartbeat: 端末の秘密値を発行できませんでした（次のハートビートで再試行）",
				"agent_id", agentID, "error", err)
		} else if token != "" {
			slog.Info("端末に REST の秘密値を発行しました（移行モード）", "agent_id", agentID)
			resp["agent_token"] = token
		}
	}

	// Uninstall-password material rides the heartbeat because it has to be on
	// the endpoint *before* it is needed: the agent verifies an uninstall with
	// the network plausibly cut, so there is no chance to fetch it then.
	// (取得は UpsertLastSeen より前。上の guard の計算を参照。)
	if guard != nil {
		resp["uninstall_guard"] = guard
	}

	c.JSON(http.StatusOK, resp)
}

// noteResponseAction records a dispatched response action and reports if it
// could not be written.
//
// **操作は済んでいて、残るのは記録だけです。** 応答は「送信しました」
// を答えていて、その記録が書けたかどうかは別の話です —— 各所とも
// `_ =` で捨てていました。落ちると、**インシデントの時系列から封じ込めの
// 操作が抜けます**（誰がいつ何をしたかの唯一の記録です）。
//
// 隔離／隔離解除は `Record` の返す id を ack の突き合わせに使うため、
// ここは通さず個別に扱います。こちらは id を必要としない片道の操作用です。
//
// 開いた行の ID を返す（記録先が無い・記録できなかったときは ""）。
func (h *AgentHandler) noteResponseAction(c *gin.Context, agentID, action, status, by string, details any) string {
	if h.ResponseActions == nil {
		return ""
	}
	id, err := h.ResponseActions.Record(c.Request.Context(), agentID, action, status, by, details)
	if err != nil {
		metrics.BackgroundFailed("response_action_record", err,
			"対応操作を記録できませんでした。インシデントの時系列から抜けます",
			"agent_id", agentID, "action", action, "status", status)
		return ""
	}
	return id
}

// dispatchRecorded は**記録の行を先に開き、その ID を付けて**端末へ送る。
//
// 端末は受け取った ID をそのまま CommandAck に入れて返し、ingestion の
// applyCommandAcks がその ID で行を success / failure に閉じる。以前の手動の
// 経路は ID を "" で送り、行は送った後に作っていたので、**ACK を受けても
// 結び付く行が無く、手で行った操作は必ず「結果が返らないまま期限切れ」に
// なっていた**（2026-12-18 の見直し A4）。
//
// 送れなかったときは、開いた行を failure に閉じる（送れていない操作を
// dispatched のまま残さない）。記録できなかったときも送る —— 記録の失敗で
// 封じ込めを止めない。その操作は結果を追えないだけで、件数には出る
// （noteResponseAction）。
func (h *AgentHandler) dispatchRecorded(c *gin.Context, agentID, action, by string, details any, send func(commandID string) error) error {
	commandID := h.noteResponseAction(c, agentID, action, store.StatusDispatched, by, details)
	if h.Commander == nil {
		return nil
	}
	err := send(commandID)
	if err != nil && commandID != "" {
		if cerr := h.ResponseActions.Complete(c.Request.Context(), commandID, store.StatusFailure, err.Error()); cerr != nil {
			slog.Warn("送出の失敗を記録に書けませんでした（行は dispatched のまま期限切れで畳まれます）",
				"agent_id", agentID, "action", action, "command_id", commandID, "error", cerr)
		}
	}
	return err
}

// containmentConfirmer is satisfied by store.ResponseActionStore.
type containmentConfirmer interface {
	ConfirmContainmentObserved(ctx context.Context, agentID string, reportedIsolated bool) (bool, error)
}

// confirmObservedContainment moves the latest dispatched isolate/unisolate to
// success (or annotates a timed-out one) once the endpoint's own heartbeat shows it took effect (#670).
//
// 隔離・解除は送出した時点で dispatched になり、完了を返す経路が端末側に
// 無いので、行は期限切れ（timeout）で終わっていた。解除がハートビートの
// 自己復旧で遅れて効いても記録からは分からず、運用者は実機を確かめる
// しかなかった。状態を名乗らない報告（空・error）では何もしない。
func (h *AgentHandler) confirmObservedContainment(ctx context.Context, agentID, reportedStatus string) {
	if reportedStatus != "online" && reportedStatus != "isolated" {
		return
	}
	cc, ok := h.ResponseActions.(containmentConfirmer)
	if !ok || cc == nil {
		return
	}
	// 記録できなくても隔離そのものは効いている。行が期限切れで終わるだけなので
	// ハートビートは止めない。
	if confirmed, err := cc.ConfirmContainmentObserved(ctx, agentID, reportedStatus == "isolated"); err != nil {
		slog.Warn("隔離／解除の実機反映を記録できませんでした", "agent_id", agentID, "error", err)
	} else if confirmed {
		slog.Info("隔離／解除が端末で反映されたことを確認しました", "agent_id", agentID, "reported", reportedStatus)
	}
}

// reconcileIsolation decides what to tell an agent whose reported isolation
// state disagrees with the database.
//
// **判定を切り出してあります。** 元は片方向だけで、`should_unisolate` の
// 分岐しかありませんでした —— 隔離コマンドが端末に届かなかったとき、
// **DB も画面も「隔離済み」、端末は繋がったまま、それを直すものが
// 何もありません**でした。
//
// `dbStatus` が真実です。指示の送信は速い経路で、届かなければ次の
// ハートビート（30 秒）がここで直します。
func reconcileIsolation(dbStatus, reportedStatus string) (shouldIsolate, shouldUnisolate bool) {
	dbIsolated := dbStatus == "isolated"
	reportedIsolated := reportedStatus == "isolated"
	switch {
	case dbIsolated && !reportedIsolated:
		return true, false
	case !dbIsolated && reportedIsolated:
		return false, true
	}
	return false, false
}

var groupColorRe = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

// validGroupColor は空（選んでいない）か `#rrggbb` だけを受けます（列の CHECK と同じ）。
func validGroupColor(c string) bool { return c == "" || groupColorRe.MatchString(c) }
