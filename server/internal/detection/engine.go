// Package detection implements the server-side detection and auto-response engine.
// Event flow:
//
//	NATS (events.>) → Detection Engine → YARA/Sigma/Behavioral matching
//	                                   → Local alert creation
//	                                   → AI Agent (Claude) for deep analysis
//	                                   → Auto-Response execution
package detection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/edr-platform/server/internal/aiconsent"
	"github.com/edr-platform/server/internal/behavioral"
	detectionrules "github.com/edr-platform/server/internal/detection/rules"
	"github.com/edr-platform/server/internal/isolation"
	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/ml"
	"github.com/edr-platform/server/internal/notification"
	"github.com/edr-platform/server/internal/safego"
	"github.com/edr-platform/server/internal/store"
	"github.com/google/uuid"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

// SIEMForwarder forwards alerts to external SIEM targets.
type SIEMForwarder interface {
	Forward(ctx context.Context, alert *SIEMAlertPayload)
}

// SIEMAlertPayload is the alert data sent to SIEM targets.
type SIEMAlertPayload struct {
	ID             string
	AgentID        string
	Hostname       string
	OS             string
	RuleName       string
	Severity       int
	Status         string
	MITRETechnique string
	AIThreatName   string
	AISummary      string
	CreatedAt      time.Time
	// RuleKey は alerts.rule_key（台帳 P4-28）。LEEF の EventID・CEF の
	// Signature ID に使う（規則ごとに安定した値。アラート ID ではない）。
	RuleKey string
}

// SuppressionHitCounter increments the hit count for a suppression rule.
type SuppressionHitCounter interface {
	IncrHitCount(ctx context.Context, ruleID string) error
}

// Engine is the central detection and auto-response orchestrator.
type Engine struct {
	nats     *nats.Conn
	js       jetstream.JetStream
	store    DetectionStore
	aiAgent  *AIAgent
	isolator Isolator
	rules    *detectionrules.RuleEngine
	// tenantOf は端末のテナントを引く（段階 2）。テナントのルールがあるときだけ使う。
	// nil ならテナントのルールはどれも当てない。
	tenantOf       TenantResolver
	notifier       *notification.Dispatcher // nil = notifications disabled
	playbooks      *PlaybookRunner          // nil = playbooks disabled
	iocMatcher     *IOCMatcher              // nil = IOC matching disabled
	suppression    *SuppressionMatcher      // nil = suppression disabled
	suppressionHit SuppressionHitCounter    // nil = hit count tracking disabled
	// selfRemediation drops alerts caused by our own containment. nil = disabled.
	selfRemediation *SelfRemediationSuppressor
	siemForwarder   SIEMForwarder        // nil = SIEM forwarding disabled
	behavioral      *ml.BehavioralEngine // nil = ML behavioral analysis disabled
	parents         *parentResolver      // resolves parent image PATH from ppid for ParentImage rules
	// stateful は状態保持型（レート・相関）検知器の束。engine_stateful.go 参照 ——
	// あのファイルは公開版スナップショットの継ぎ目なので、個々の検知器への参照を
	// engine.go に書き戻さないこと。
	stateful       statefulDetectors
	baseline       *behavioral.Engine  // nil = per-agent baseline checks disabled
	baselineAlerts bool                // gate baseline unknown-process alerts
	baselineSeen   map[string]struct{} // dedup: agentID|process already alerted
	baselineMu     sync.Mutex
	alertDedup     map[string]time.Time // dedup: agentID|title → last save time
	alertDedupMu   sync.Mutex
	mu             sync.RWMutex
	config         EngineConfig
}

// alertDedupWindow は同一 (エージェント+アラート題名) の再発火を抑制する時間窓。
// AlertPipeline(NATS sigma 経路)は既に5分窓 dedup を持つが、Engine(RuleEngine/
// typedFindings 経路)には無く、network イベント毎に発火する状態系ルール
// (例: "Publicly Accessible RDP Service")が同一 finding を秒間隔で無限に新規
// 行として書き続けアラートを氾濫させていた。両経路の意味論を揃えて横断的に抑制する。
const alertDedupWindow = 5 * time.Minute

// lineageDedupWindow は親子の系統（ProcessLineageAnalyzer）の間引きの窓。
// 鍵 "lineage|<agent>|<行>" はこの窓でしか使わない（isDuplicateAlertWithin の約束）。
const lineageDedupWindow = time.Hour

// DetectionConsumerName は server-detect（Engine）が EVENTS ストリームに張る
// durable consumer の名前。api の待機系（stateful_standby.go）はこの consumer の
// 進み具合で server-detect の生死を判定するので、名前を変えるなら両方が変わる
// よう、ここ 1 か所にだけ書く。
const DetectionConsumerName = "detection-engine"

// SetBaselineEngine attaches a per-agent behavioral baseline engine. When enabled,
// the live process path flags processes never seen in an agent's own history
// (deduped once per agent+process, gated, low severity). The engine's in-memory
// baselines must be built separately (BuildBaseline) — the detection process runs
// its own builder so this is self-contained.
// SetTenantResolver はテナントのルールを当てるための引き手を設定する（段階 2）。
func (e *Engine) SetTenantResolver(r TenantResolver) { e.tenantOf = r }

// ruleTenant はこのイベントに当てるテナントを返す。テナントのルールが無ければ、
// 端末を引かずに ""（共有のルールだけ）。引けなければ ""（今までどおり）。
func (e *Engine) ruleTenant(ctx context.Context, agentID string) string {
	if e.tenantOf == nil || agentID == "" || !e.rules.HasTenantRules() {
		return ""
	}
	tenant, err := e.tenantOf(ctx, agentID)
	if err != nil {
		slog.Warn("検知エンジン: 端末のテナントを引けません。共有のルールだけで評価します",
			"agent_id", agentID, "error", err)
	}
	return tenant
}

func (e *Engine) SetBaselineEngine(b *behavioral.Engine, enabled bool) {
	e.baseline = b
	e.baselineAlerts = enabled
	e.baselineSeen = make(map[string]struct{}, 4096)
}

// buildBaselineAlert は行動ベースライン逸脱を保存すべきアラートに変換します。
//
// **切り出してあるのは、ここが結線の切れやすい場所だからです。** severity は
// 以前 4 固定で、画面の「逸脱感度」は保存されるだけでした。behavioral 側で
// 感度を severity に写しても、この組み立てが anom を読まなければ画面の設定は
// また効かなくなります —— そして behavioral のテストは通ったままです。
func buildBaselineAlert(anom *behavioral.AnomalyEvent, agentID, hostname, platform, process string, flatEvent map[string]interface{}) *StoredAlert {
	var raw json.RawMessage
	if len(flatEvent) > 0 {
		raw = iocRawEvent(flatEvent)
	}
	return &StoredAlert{
		RuleKey:  detectorKey("behavioral_baseline"),
		Source:   AlertSourceBaseline,
		ID:       generateAlertID(),
		AgentID:  agentID,
		Hostname: hostname,
		OS:       platform,
		RuleName: "行動ベースライン: 未知のプロセスが不審な場所から実行",
		// 画面の「逸脱感度」から来ます。上限 8 は behavioral.deviationSeverity
		// 側で担保しています (自動隔離帯 9 に単独で届かせない)。
		Severity:    anom.AlertSeverity,
		Status:      "open",
		Title:       "通常見られないプロセスが不審な場所から実行: " + process,
		Description: anom.Detail,
		MITRETech:   "T1059",
		// きっかけになったプロセスの開始イベント。無いと画面にも調査にも
		// 「どのコマンドラインで・どの親から」が出ない（2026-11-05 の検証 EC2 で
		// baseline の 7 日分 16 件がすべて raw_event 無しだった）。
		RawEvent:  raw,
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}
}

// markBaselineSeen records (and reports first-seen of) an agent+process key so the
// same unknown process is alerted only once. Bounded to avoid unbounded growth.
func (e *Engine) markBaselineSeen(key string) bool {
	e.baselineMu.Lock()
	defer e.baselineMu.Unlock()
	if _, ok := e.baselineSeen[key]; ok {
		return false
	}
	if len(e.baselineSeen) > 50000 {
		e.baselineSeen = make(map[string]struct{}, 4096) // reset cap
	}
	e.baselineSeen[key] = struct{}{}
	return true
}

// isDuplicateAlert reports whether an alert with the same (agent, title) key was
// saved within alertDedupWindow, recording the current time otherwise. Mirrors
// AlertPipeline.isDuplicate so both detection paths collapse a continuously
// re-asserting finding (a state condition like exposed-RDP, or a benign recurring
// memory region) into one alert per window instead of thousands of rows.
// The key space is bounded by (#agents × #distinct titles), so no eviction is
// needed beyond a safety cap.
func (e *Engine) isDuplicateAlert(key string) bool {
	return e.isDuplicateAlertWithin(key, alertDedupWindow)
}

// isDuplicateAlertWithin is isDuplicateAlert with a caller-chosen window
// (RuleMatch.DedupWindow). The map is shared, so a key must only ever be used
// with one window — the memory JIT class gets its own title for that reason.
func (e *Engine) isDuplicateAlertWithin(key string, window time.Duration) bool {
	e.alertDedupMu.Lock()
	defer e.alertDedupMu.Unlock()
	if last, ok := e.alertDedup[key]; ok && time.Since(last) < window {
		return true
	}
	if len(e.alertDedup) > 100000 {
		e.alertDedup = make(map[string]time.Time, 4096) // safety cap: reset
	}
	e.alertDedup[key] = time.Now()
	return false
}

// SetSuppressionHitCounter attaches a hit counter for suppression rule tracking.
// SetSelfRemediationSuppressor wires the self-inflicted-alert filter. nil は無効。
func (e *Engine) SetSelfRemediationSuppressor(s *SelfRemediationSuppressor) {
	e.selfRemediation = s
}

func (e *Engine) SetSuppressionHitCounter(c SuppressionHitCounter) {
	e.suppressionHit = c
}

// SetSIEMForwarder attaches a SIEM forwarder to the engine.
func (e *Engine) SetSIEMForwarder(f SIEMForwarder) {
	e.siemForwarder = f
}

// SetBehavioralEngine attaches an ML behavioral engine for process lineage analysis.
func (e *Engine) SetBehavioralEngine(b *ml.BehavioralEngine) {
	e.behavioral = b
}

type EngineConfig struct {
	// Auto-response is fully automated (no human approval needed)
	AutoResponseEnabled bool
	// Minimum severity for AI analysis (saves API costs)
	AIAnalysisMinSeverity int
	// Minimum anomaly score from local ML to trigger AI analysis
	AIAnalysisMinAnomalyScore float64
	// Maximum concurrent AI analyses
	AIAnalysisConcurrency int
	// Minimum alert severity required to trigger auto-isolation (1-10, default 9).
	// A rule must also have auto_isolate=true. Set to 0 to disable threshold enforcement.
	AutoIsolateSeverityThreshold int

	// 除外リスト（AUTO_ISOLATE_EXEMPT）はここには無い。判定も記録も Gatekeeper が
	// 行う（isolation.Config.Exempt）。以前はここにも同じ一覧があり、エンジン側が
	// 先に return していたため、除外された端末の隔離判断が response_actions に
	// 残らなかった。

	// GeoIPEnrichEnabled turns on asynchronous country_code enrichment of external
	// network destinations (non-blocking, cached) through the GeoIP provider
	// (GEOIP_CITY_DB local mmdb, or GEOIP_PROVIDER=ip-api). Off by default.
	GeoIPEnrichEnabled bool
	// UEBAAnomalyThreshold is the accumulated behavioral risk score (0-100) at or
	// above which a standalone UEBA anomaly alert is raised, independent of any
	// signature match. 0 (default) disables the standalone alert.
	UEBAAnomalyThreshold float64
}

type DetectionStore interface {
	AlertStore
	SaveAlert(ctx context.Context, alert *StoredAlert) error
	UpdateAlert(ctx context.Context, id string, update AlertUpdate) error
	GetAlert(ctx context.Context, id string) (*StoredAlert, error)
	SaveResponseAction(ctx context.Context, action *ResponseActionLog) error
}

type StoredAlert struct {
	ID       string
	AgentID  string
	Hostname string
	OS       string
	RuleID   string
	// RuleKey は alerts.rule_key（store.AlertRuleKey*、台帳 P4-28）。RuleID が
	// あれば空でよい（rule:<RuleID> を導く）。無い書き手は必ず埋める。
	RuleKey     string
	RuleName    string
	Severity    int
	Status      string
	Title       string
	Description string
	EventIDs    []string
	// EventTime はイベントが端末で実際に起きた時刻。nil は「発生時刻を
	// 知らない」であって「遅れが無い」ではない。CreatedAt は行を書いた
	// 時刻なので、検知が滞留すると両者はずれる。
	EventTime *time.Time
	MITRETech string
	// Source は「どの検知経路が鳴らしたか」を alerts.source に残すためのもの。
	// 空なら列の既定 'custom' になる。検証環境の実測 (2026-09-03) では
	// 797,729 件のうち 796,869 件が 'custom' で、経路の切り分けが
	// アラート題名の接頭辞からの推測に頼るしかなかった。
	Source string
	// MITRETags is the FULL set of ATT&CK techniques the matching rule maps to
	// (a correlation alert like the discovery burst covers many). Persisted to
	// ai_mitre_tags so each detected technique is credited, not just MITRETech.
	MITRETags []string
	// AutoIsolate carries the MATCH's isolation intent, which is not always
	// recoverable from the rules table. Heuristic detectors (ransomware /
	// process-threat / C2 correlators) emit matches with RuleID "" — there is no DB
	// row to look the flag up on — so without this field their `AutoIsolate: true`
	// was silently discarded. See applyRuleBasedResponse.
	AutoIsolate  bool
	AnomalyScore float64
	// AnomalySource は AnomalyScore を「誰が」押したかです。同じ 0–1 の列に
	// 意味の違う 2 つの値が入っており、記録していなかったので画面が読み分けら
	// れませんでした（UEBA ボードが頻度異常の 1.0 を「行動リスク 100%」として
	// 描いていた）。値は AnomalySourceUEBA / AnomalySourceZScore。
	// 空文字＝スコアなし（0）または由来未記録。
	AnomalySource string
	RawEvent      json.RawMessage
	AIAnalysis    *ThreatAnalysis
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

type AlertUpdate struct {
	Status     *string
	AIAnalysis *ThreatAnalysis
	UpdatedAt  time.Time
}

type ResponseActionLog struct {
	ID         string
	AlertID    string
	AgentID    string
	ActionType string
	Target     string
	Reason     string
	ExecutedBy string // "ai_agent" | "auto_rule" | user ID
	Success    bool
	Error      string
	ExecutedAt time.Time
}

func NewEngine(
	nc *nats.Conn,
	store DetectionStore,
	aiAgent *AIAgent,
	isolator Isolator,
	rules *detectionrules.RuleEngine,
	notifier *notification.Dispatcher,
	playbooks *PlaybookRunner,
	iocMatcher *IOCMatcher,
	suppression *SuppressionMatcher,
	config EngineConfig,
) (*Engine, error) {
	js, err := jetstream.New(nc)
	if err != nil {
		return nil, fmt.Errorf("JetStream初期化に失敗しました: %w", err)
	}
	return &Engine{
		nats:        nc,
		js:          js,
		store:       store,
		aiAgent:     aiAgent,
		isolator:    isolator,
		rules:       rules,
		notifier:    notifier,
		playbooks:   playbooks,
		iocMatcher:  iocMatcher,
		suppression: suppression,
		parents:     newParentResolver(),
		stateful:    newStatefulDetectors(config),
		alertDedup:  make(map[string]time.Time),
		config:      config,
	}, nil
}

// Start begins consuming events from NATS and processing them.
func (e *Engine) Start(ctx context.Context) error {
	// Create consumer for all event types
	stream, err := e.js.Stream(ctx, "EVENTS")
	if err != nil {
		return fmt.Errorf("get events stream: %w", err)
	}

	// Per-process worker concurrency. Env-tunable so a single replica can be
	// scaled vertically, and so MaxAckPending can be derived from it (below).
	concurrency := detEnvInt("DETECTION_CONCURRENCY", 20)

	// MaxAckPending must stay aligned with the REAL worker parallelism, NOT set
	// to a large fixed number. JetStream prefetches up to MaxAckPending messages
	// to the client; only `concurrency` of them are processed at a time and the
	// rest sit buffered with their AckWait timer already ticking. If the buffered
	// backlog can't drain within AckWait, those messages time out and get
	// redelivered BEFORE they are ever processed — a redelivery storm that burns
	// throughput on duplicates and stalls the consumer's ack_floor (observed live:
	// MaxAckPending=1024 vs 20 workers → ~64s tail wait ≫ 30s AckWait → ~0 net
	// progress while pending grew). Default to a small multiple of concurrency so
	// the buffer always drains well within AckWait. Shared across replicas (the
	// durable is one consumer), so keep the value identical on every replica.
	maxAckPending := detEnvInt("DETECTION_MAX_ACK_PENDING", concurrency*3)

	// AckWait bounds how long a delivered-but-unacked message waits before
	// redelivery. Made explicit (default 60s) with headroom over real per-message
	// processing time so a transiently slow message is not needlessly redelivered.
	// A genuinely poison message still hits MaxDeliver and is dropped, advancing
	// ack_floor instead of pinning it.
	ackWait := time.Duration(detEnvInt("DETECTION_ACK_WAIT_SEC", 60)) * time.Second

	consumer, err := stream.CreateOrUpdateConsumer(ctx, jetstream.ConsumerConfig{
		Durable:       DetectionConsumerName,
		FilterSubject: "events.>",
		AckPolicy:     jetstream.AckExplicitPolicy,
		MaxDeliver:    3,
		MaxAckPending: maxAckPending,
		AckWait:       ackWait,
	})
	if err != nil {
		return fmt.Errorf("create consumer: %w", err)
	}

	// Start workers: one lane per unit of concurrency, keyed by agent, so one
	// agent's events are processed in delivery order (see agent_lanes.go). Each
	// lane can queue maxAckPending jobs — JetStream never has more than that in
	// flight, so the delivery callback only blocks when a single agent alone fills
	// its lane.
	lanes := newAgentLanes(concurrency, maxAckPending)
	lanes.run(ctx)
	// Windows のファイルバーストの保留を 1 秒ごとに判定する（file_burst.go の猶予）。
	safego.Loop("detection.Engine.flushFileBursts", func() { e.flushFileBursts(ctx) })
	slog.Info("検知consumerを起動しました",
		"durable", DetectionConsumerName,
		"concurrency", concurrency,
		"ordering", "per-agent",
		"max_ack_pending", maxAckPending,
		"ack_wait", ackWait.String(),
	)

	cc, err := consumer.Consume(safego.Callback("detection.Engine.consume", func(msg jetstream.Msg) {
		lanes.submit(msg.Subject(), func() {
			if err := e.processMessage(ctx, msg); err != nil {
				slog.Error("event processing failed", "error", err)
				// Nak が通らないと再配信されず、そのイベントは失われる。
				if nakErr := msg.Nak(); nakErr != nil {
					slog.Warn("NATS Nak に失敗しました(再配信されません)", "error", nakErr)
				}
				return
			}
			// Ack が通らないと ack_wait 後に再配信される。処理は済んでいるので
			// 重複検知の原因になる。
			if ackErr := msg.Ack(); ackErr != nil {
				slog.Warn("NATS Ack に失敗しました(再配信される可能性があります)", "error", ackErr)
			}
		})
	}))
	if err != nil {
		return fmt.Errorf("start consumer: %w", err)
	}
	defer cc.Stop()

	// Publish consumer backpressure (pending message count) so ops can alert when
	// detection falls behind ingestion before it stalls outright.
	safego.Loop("detection.Engine.monitorConsumerLag", func() { e.monitorConsumerLag(ctx, consumer) })

	// Subscribe to cloud events from cloud poller
	cloudSub, err := e.nats.Subscribe("cloud.events.>", safego.Callback("detection.nats:cloud.events.>", func(msg *nats.Msg) {
		payload, err := ParseCloudEvent(msg.Data)
		if err != nil {
			// 読めなかったクラウドイベントは検知に回りません。黙って
			// 捨てると、その分だけ「何も起きなかった」ことになります。
			slog.Error("detection: クラウドイベントを解釈できませんでした",
				"subject", msg.Subject, "bytes", len(msg.Data), "error", err)
			return
		}

		verdict := DefaultCloudRules.Evaluate(payload)
		if !verdict.Suspicious {
			return
		}

		alert := &StoredAlert{
			RuleKey:  detectorKey("cloud_operation"),
			Source:   AlertSourceCloud,
			ID:       generateAlertID(),
			Hostname: payload.Hostname,
			// RuleID intentionally empty: alerts.rule_id is uuid-typed; a non-UUID
			// sentinel makes the INSERT fail (SQLSTATE 22P02). Identity is in RuleName.
			RuleID:      "",
			RuleName:    "クラウド不審操作検知",
			Severity:    verdict.Severity,
			Status:      "open",
			Title:       "不審なクラウド操作を検出: " + payload.EventType,
			Description: verdict.Reason,
			MITRETech:   verdict.Technique,
			CreatedAt:   time.Now(),
			UpdatedAt:   time.Now(),
		}
		e.enrichAnomalyScore(ctx, alert)
		// **`context.Background()` では書けません。** この ctx は
		// `cmd/detection` が `store.WithSystemAccess` を張ったもので、
		// `PrepareConn` はそれを見て `app.tenant_id` に `system` を置きます。
		// alerts の RLS からは「未設定なら全テナント可」の抜け道を落として
		// あるので (migration 453)、名乗らない接続の INSERT は 42501 で
		// 拒まれます —— 検知はしたのにアラートが残りません。
		if err := e.store.SaveAlert(ctx, alert); err != nil {
			slog.Error("クラウドアラートの保存に失敗しました", "error", err)
			metrics.AlertInsertFailures.WithLabelValues("cloud").Inc()
			return
		}
		metrics.AlertsCreated.Add(1)
		e.publishAlert(context.Background(), alert)
		if e.notifier != nil && alert.Severity >= 5 {
			safego.Go("detection.Engine.sendNotification", func() { e.sendNotification(context.Background(), alert, nil) })
		}
		slog.Info("クラウド不審操作検知",
			"provider", payload.Provider,
			"event_type", payload.EventType,
			"hostname", payload.Hostname,
		)
	}))
	if err != nil {
		return fmt.Errorf("subscribe cloud events: %w", err)
	}
	defer cloudSub.Unsubscribe()

	// Block until context is cancelled
	<-ctx.Done()
	return nil
}

// processMessage handles a single event from NATS JetStream.
// typedFindings derives the non-Sigma detection matches from an event's type and
// flattened fields: DNS tunneling/DGA heuristics, agent-side YARA/threat-intel
// verdicts, and memory/credential-access findings. Pure over (eventType,
// flatEvent) so each source is regression-testable without the engine, DB or
// NATS. Every match uses an empty RuleID — alerts.rule_id is uuid-typed, so a
// non-UUID string there fails the INSERT (the bug that silently broke six
// sources, 2026-06); the identity lives in RuleName/Title.
func typedFindings(eventType string, flatEvent map[string]interface{}) []*detectionrules.RuleMatch {
	var matches []*detectionrules.RuleMatch

	// Heuristic DNS tunneling / exfiltration detection (T1048.003 / T1071.004).
	// Volume-based behavioral rules catch beaconing; this catches low-and-slow
	// exfil whose structure (long, high-entropy encoded name) betrays it.
	if eventType == "dns" {
		serverFired := false
		if q, _ := flatEvent["query"].(string); q != "" {
			if v := AnalyzeDNSQuery(q); v.Suspicious {
				serverFired = true
				matches = append(matches, &detectionrules.RuleMatch{
					RuleKey:     detectorKey("dns_exfil_heuristic"),
					RuleID:      "",
					RuleName:    "DNSトンネリング/データ流出の疑い",
					RuleType:    "heuristic",
					Severity:    7,
					Title:       "[HEURISTIC] DNSトンネリング/データ流出の疑い",
					Description: "DNSクエリの構造（長さ・高エントロピー・エンコード文字列）がDNSトンネリング/データ流出に合致: " + strings.Join(v.Reasons, ", "),
					MITRETags:   []string{"T1048.003", "T1071.004"},
				})
			}
			// DGA: the registrable domain itself looks algorithmically generated — the
			// rendezvous pattern of C2 that cycles through generated domains. Distinct
			// from exfil (encoded subdomain payload), so checked separately.
			if v := AnalyzeDGA(q); v.Suspicious {
				serverFired = true
				matches = append(matches, &detectionrules.RuleMatch{
					RuleKey:     detectorKey("dns_dga"),
					RuleID:      "",
					RuleName:    "DGA（アルゴリズム生成ドメイン）の疑い",
					RuleType:    "heuristic",
					Severity:    6,
					Title:       "[HEURISTIC] DGA（アルゴリズム生成C2ドメイン）の疑い",
					Description: "ドメイン '" + v.Domain + "' がアルゴリズム生成の特徴に合致（DGA型C2の疑い）: " + strings.Join(v.Reasons, ", "),
					MITRETags:   []string{"T1568.002", "T1071.004"},
				})
			}
		}
		// Agent-side DNS verdict (is_suspicious): the endpoint resolver flagged the
		// query as DGA/homograph on-host and shipped that verdict, but it was
		// discarded here while the server recomputed its own heuristics. Honor it
		// when the server heuristics did NOT already fire — the agent models signals
		// the server does not (e.g. IDN/homograph confusables), so dropping it lost
		// real detections. Mirrors how yara_matched / threat_intel_matched agent
		// verdicts are surfaced. Gated on serverFired to avoid a duplicate alert.
		if !serverFired {
			if susp, _ := flatEvent["is_suspicious"].(bool); susp {
				q, _ := flatEvent["query"].(string)
				if q == "" {
					q = "不明"
				}
				matches = append(matches, &detectionrules.RuleMatch{
					RuleKey:     detectorKey("agent_dns_verdict"),
					RuleID:      "",
					RuleName:    "エージェントDNS判定: DGA/ホモグラフの疑い",
					RuleType:    "heuristic",
					Severity:    5,
					Title:       "[HEURISTIC] エージェント側DNS判定で不審と判定: " + q,
					Description: "エージェントがDNSクエリ '" + q + "' をDGA/ホモグラフ（類似綴りドメイン）としてオンホストで不審と判定しました。サーバ側ヒューリスティックが検出しない信号（IDN/ホモグラフ等）を回収。",
					MITRETags:   []string{"T1568.002", "T1071.004"},
				})
			}
		}
	}

	// TLS fingerprint (JA3/JA3S) match against the C2-framework blocklist. An
	// implant's TLS stack fingerprints consistently regardless of its C2 domain or
	// IP, so this catches beaconing whose 5-tuple and command line are unremarkable —
	// the "プロセス署名なきC2" gap that signature/LOLBin rules cannot cover.
	if eventType == "tls_handshake" {
		dstIP, _ := flatEvent["dst_ip"].(string)
		sni, _ := flatEvent["sni"].(string)
		dstDesc := dstIP
		if sni != "" {
			dstDesc = sni + " (" + dstIP + ")"
		}
		ja3, _ := flatEvent["ja3"].(string)
		ja3s, _ := flatEvent["ja3s"].(string)
		for _, fp := range []struct {
			md5, kind string
		}{{ja3, "JA3"}, {ja3s, "JA3S"}} {
			if sig, ok := matchJA3(fp.md5); ok {
				matches = append(matches, &detectionrules.RuleMatch{
					RuleKey:     detectorKey("c2_tls_fingerprint"),
					RuleID:      "",
					RuleName:    "C2ツール既知TLSフィンガープリント(" + fp.kind + ")一致: " + sig.Tool,
					RuleType:    "behavioral",
					Severity:    sig.Severity,
					Title:       "[BEHAVIORAL] 既知C2の" + fp.kind + "フィンガープリント一致: " + sig.Tool,
					Description: fmt.Sprintf("%s への TLS ハンドシェイクの %s フィンガープリント(%s)が既知の %s と一致（プロセス署名なきC2の疑い）", dstDesc, fp.kind, fp.md5, sig.Tool),
					MITRETags:   sig.MITRETags,
				})
			}
		}
	}

	// Surface high-confidence agent-side verdicts as alerts. These were computed
	// on the endpoint and previously dropped during normalization (now lifted in
	// ingestion); acting on them recovers on-endpoint YARA and threat-intel hits.
	if v, _ := flatEvent["yara_matched"].(bool); v {
		ids, _ := flatEvent["yara_rule_ids"].([]interface{})
		matches = append(matches, &detectionrules.RuleMatch{
			RuleKey:     detectorKey("agent_yara"),
			RuleID:      "",
			RuleName:    "エージェントYARA検知",
			RuleType:    "yara",
			Severity:    8,
			Title:       "[YARA] エージェント上でYARAルールに一致",
			Description: fmt.Sprintf("エージェントがファイルをYARAルールに一致と判定しました (rules: %v)", ids),
			MITRETags:   []string{"T1204"},
		})
	}
	if v, _ := flatEvent["threat_intel_matched"].(bool); v {
		cat, _ := flatEvent["threat_intel_category"].(string)
		src, _ := flatEvent["threat_intel_source"].(string)
		matches = append(matches, &detectionrules.RuleMatch{
			RuleKey:     detectorKey("threat_intel"),
			RuleID:      "",
			RuleName:    "脅威インテリジェンス一致",
			RuleType:    "ioc",
			Severity:    7,
			Title:       "[THREAT-INTEL] 既知の悪性インフラへの通信",
			Description: fmt.Sprintf("エージェントの脅威インテリ照合に一致 (category: %s, source: %s)", cat, src),
			MITRETags:   []string{"T1071"},
		})
	}
	// Memory/injection finding (M1 scanner): the agent emits only vetted suspicious
	// regions (RWX / unbacked-executable), so surface each as an alert. Unbacked
	// executable memory (floating code) is the stronger injection signal.
	if eventType == "memory" {
		proc, _ := flatEvent["process_name"].(string)
		reason, _ := flatEvent["reason"].(string)
		addr, _ := flatEvent["address"].(string)
		unbacked, _ := flatEvent["unbacked"].(bool)
		rwx, _ := flatEvent["rwx"].(bool)
		yaraMatched, _ := flatEvent["yara_matched"].(bool)
		perms, _ := flatEvent["perms"].(string)
		writable := strings.Contains(strings.ToLower(perms), "w")

		// FP gate: an unbacked but NON-writable (r-x) executable region, with no
		// YARA hit, in a known-benign long-running system daemon is the floating-code
		// false-positive firehose (~3.6k/7d on the verification EC2 — e.g.
		// unattended-upgrades / networkd-dispatcher, whose mapped shared objects the
		// scanner intermittently reports as "unbacked" r-x). The strong injection
		// signals are NEVER gated: a currently writable+executable region (rwx / W^X
		// violation), a YARA match, or the same finding in any non-allowlisted process
		// all still alert. Telemetry is persisted to `events` regardless — only the
		// alert is suppressed.
		module, _ := flatEvent["module"].(string)
		modulePath, _ := flatEvent["module_path"].(string)
		moduleOffset, _ := flatEvent["module_offset"].(string)
		if unbacked && !rwx && !writable && !yaraMatched && isBenignMemoryRegionProcess(proc) {
			// suppressed benign floating-code FP
		} else if rwx && !unbacked && isSecurityCriticalModule(module) {
			// A security-relevant system DLL whose code page was made writable:
			// the shape of an AMSI bypass (amsi.dll!AmsiScanBuffer) or an ETW /
			// API-hook patch (ntdll.dll, kernelbase.dll). Raised above the generic
			// RWX alert, which could not name the DLL before the agent sent it,
			// and given its own title so it is not folded into that alert.
			matches = append(matches, &detectionrules.RuleMatch{
				RuleKey:  detectorKey("memory_security_dll_patch"),
				RuleID:   "",
				RuleName: "メモリ検知: セキュリティ関連 DLL のコード書き換え",
				RuleType: "memory",
				// 7, one above the generic file-backed RWX (6), not higher: other
				// security products hook ntdll/kernelbase in user mode, and this
				// has not been measured on a host that runs one.
				Severity:    7,
				Title:       "[MEMORY] セキュリティ関連 DLL のコード書き換え: " + module + " (" + proc + ")",
				Description: fmt.Sprintf("%s (process=%s module=%s +%s path=%s addr=%s)。AMSI・ETW の無効化や API フックで使われる形です", reason, proc, module, moduleOffset, modulePath, addr),
				MITRETags:   []string{"T1562.001", "T1055"},
			})
		} else if rwx && !unbacked && !yaraMatched && isDotNetFrameworkCLR(module, modulePath) {
			// .NET Framework's CLR makes one page of its own image writable to
			// patch code at run time. Found 2026-11-04: on ENDPOINT-01 the region was
			// clr.dll +0x3000, 8 KB, PAGE_EXECUTE_READWRITE (allocated
			// WRITECOPY), at exactly the address of that day's alert; the same
			// offset, size and entropy (6.12) on ENDPOINT-02, and in ngentask,
			// taskhostw, tzsync and BackgroundDownload, since 2026-08. None of the
			// 80 modules in a PowerShell process has a writable+executable section
			// in its file, so this is the runtime's own doing, not the image.
			// Same treatment as the JIT pages: kept, lowered, folded per day.
			matches = append(matches, &detectionrules.RuleMatch{
				RuleKey:     detectorKey("memory_dotnet_jit_rwx"),
				RuleID:      "",
				RuleName:    "メモリ検知: .NET JIT と同じ形の RWX 領域",
				RuleType:    "memory",
				Severity:    4,
				Title:       "[MEMORY] .NET JIT と同じ形の RWX 領域: " + proc,
				Description: fmt.Sprintf("%s (process=%s module=%s +%s addr=%s)。.NET Framework の CLR（clr.dll）が自分のコードを書き換えるための領域です。端末ごとに 1 日 1 件にまとめています", reason, proc, module, moduleOffset, addr),
				MITRETags:   []string{"T1055"},
				DedupWindow: managedRuntimeJITDedupWindow,
			})
		} else if rwx && unbacked && !yaraMatched && isManagedRuntimeJITProcess(proc) {
			// The .NET JIT's own shape. Windows PowerShell (.NET Framework) JITs
			// into anonymous RWX pages, so EVERY powershell.exe the 60s scan
			// happens to catch alive produced this sev-7 alert: on the Windows
			// measurement endpoint ENDPOINT-02, 4-21 a day since 2026-09-30, all
			// powershell.exe, zero YARA hits, the processes being SSM's own
			// (inventory WMI queries, Run Command) — and, during the 2026-11-04
			// CI measurement, the measurement's PowerShell itself.
			//
			// It is not dropped: allowlisting powershell.exe would blind fileless
			// PowerShell, T1055 and T1620, which live in exactly this memory. It
			// is kept visible, at a severity below notification (5), under its own
			// title, and folded to one alert per agent per day. Telemetry is
			// persisted regardless. The strong signals still alert as before at
			// 6/7: a YARA match, an RWX or unbacked region in any other process,
			// and an unbacked non-RWX region in powershell.exe.
			matches = append(matches, &detectionrules.RuleMatch{
				RuleKey:     detectorKey("memory_dotnet_jit_rwx"),
				RuleID:      "",
				RuleName:    "メモリ検知: .NET JIT と同じ形の RWX 領域",
				RuleType:    "memory",
				Severity:    4,
				Title:       "[MEMORY] .NET JIT と同じ形の RWX 領域: " + proc,
				Description: fmt.Sprintf("%s (process=%s addr=%s)。PowerShell の JIT と見分けのつかない形（RWX・非バック・YARA 不一致）なので重大度を下げ、端末ごとに 1 日 1 件にまとめています。同じ形の後続はテレメトリ（events）にだけ残ります", reason, proc, addr),
				MITRETags:   []string{"T1055"},
				DedupWindow: managedRuntimeJITDedupWindow,
			})
		} else {
			sev := 6
			if unbacked {
				sev = 7
			}
			matches = append(matches, &detectionrules.RuleMatch{
				RuleKey:     detectorKey("memory_suspicious_exec_region"),
				RuleID:      "",
				RuleName:    "メモリ検知: 不審な実行メモリ領域",
				RuleType:    "memory",
				Severity:    sev,
				Title:       "[MEMORY] 不審な実行メモリ領域: " + proc,
				Description: fmt.Sprintf("%s (process=%s addr=%s)", reason, proc, addr),
				MITRETags:   []string{"T1055"}, // Process Injection
			})
		}
	}
	// Credential-access finding: a process read another process's memory. Two
	// sources with very different base rates:
	//   - Windows (ObRegisterCallbacks, M3): a PROCESS_VM_READ open of lsass.exe —
	//     rare and almost always the LSASS read used by dumpers (mimikatz/procdump).
	//   - Linux (eBPF LSM ptrace_access_check): fires on EVERY cross-process
	//     ptrace/mem access, the overwhelming majority of which is benign system
	//     activity (systemd-journal reading /proc, runc/containerd namespace setup,
	//     landscape-sysinfo). Alerting on all of it floods false "LSASS" positives.
	// Branch on access_mask: "ptrace_mode=.." ⇒ Linux; allowlist benign tracers so
	// only anomalous accessors (gdb/strace/python/dd, custom tools) surface as
	// T1003/T1055. enforced=true means the access was stripped/denied.
	if eventType == "credential_access" {
		srcProc, _ := flatEvent["source_image"].(string)
		if srcProc == "" {
			srcProc = "不明"
		}
		tgtProc, _ := flatEvent["target_image"].(string)
		if tgtProc == "" {
			tgtProc = "不明"
		}
		accessMask, _ := flatEvent["access_mask"].(string)
		enforced, _ := flatEvent["enforced"].(bool)

		if strings.HasPrefix(accessMask, "ptrace_mode=") {
			// Linux ptrace/mem access. Two suppressions, telemetry always kept in
			// `events` for hunting/correlation — only the ALERT is gated:
			//   1. ATTACH-mode only. The LSM ptrace_access_check hook fires on
			//      ptrace_may_access, which the kernel also calls for benign /proc
			//      reads. `ps`/`top`/`pgrep` scanning /proc/<pid>/{stat,status,cmdline}
			//      trigger PTRACE_MODE_READ (0x0d = READ_FSCREDS, no ATTACH bit) on
			//      EVERY pid — a firehose (~97k alerts/7d on the verification EC2,
			//      e.g. "ps → kworker/0:2", "ps → docker-proxy"). The actual
			//      credential-dump / injection primitive (process_vm_readv,
			//      open /proc/pid/mem, PTRACE_ATTACH) always carries PTRACE_MODE_ATTACH
			//      (0x02). Gating on ATTACH keeps mimikatz/gdb/strace-style reads while
			//      dropping the /proc-enumeration noise (which also fed the detection
			//      consumer backlog).
			//   2. Benign system tracers (isBenignLinuxTracer) as before.
			if ptraceModeIsAttach(accessMask) && !isBenignLinuxTracer(srcProc) {
				sev := 6
				if isSensitiveCredTarget(tgtProc) {
					sev = 8 // reading a credential-bearing process (sshd, agents, keyrings)
				}
				matches = append(matches, &detectionrules.RuleMatch{
					RuleKey:  detectorKey("cred_linux_process_memory"),
					RuleID:   "",
					RuleName: "認証情報/メモリアクセス: プロセス間ptrace/mem読取 (Linux)",
					RuleType: "credential_access",
					Severity: sev,
					Title:    "[CRED] プロセスメモリ・アクセス（認証情報ダンプ/インジェクションの疑い）: " + srcProc + " → " + tgtProc,
					Description: fmt.Sprintf("プロセス %s (pid=%v) が %s (pid=%v) のメモリに %s でアクセス",
						srcProc, flatEvent["source_pid"], tgtProc, flatEvent["target_pid"], accessMask),
					MITRETags: []string{"T1003", "T1055"}, // Credential Dumping / Process Injection
				})
			}
		} else {
			// Windows LSASS. Severity 8 (below auto-isolate) until an AV/system
			// allowlist exists, since legitimate security tools also read LSASS.
			verdict := "検知（audit・許可）"
			if enforced {
				verdict = "拒否（VM_READ剥奪・ダンプ阻止）"
			}
			matches = append(matches, &detectionrules.RuleMatch{
				RuleKey:  detectorKey("cred_lsass_handle"),
				RuleID:   "",
				RuleName: "認証情報アクセス: LSASSハンドル(PROCESS_VM_READ)",
				RuleType: "credential_access",
				Severity: 8,
				Title:    "[CRED] LSASSメモリ・アクセス（認証情報ダンプの疑い）: " + srcProc,
				Description: fmt.Sprintf("プロセス %s (pid=%v) が lsass.exe (pid=%v) を %s で開封 [%s]",
					srcProc, flatEvent["source_pid"], flatEvent["target_pid"], accessMask, verdict),
				MITRETags: []string{"T1003.001"}, // OS Credential Dumping: LSASS Memory
			})
		}
	}

	// Process-block decision (agent-side prevention): the agent already blocked a
	// process and reports {process_name, pid, action, rule_name, severity}. This
	// was ingested and persisted to events but had no detection consumer — so a
	// prevention left no alert (zero visibility into what the agent stopped).
	// Surface it as a BLOCKED alert; the "阻止" wording also marks it on the
	// Protection axis (attack-scorer isBlocking).
	if eventType == "process_block" {
		proc, _ := flatEvent["process_name"].(string)
		action, _ := flatEvent["action"].(string)
		ruleName, _ := flatEvent["rule_name"].(string)
		sev := 7
		switch s := flatEvent["severity"].(type) {
		case float64: // JSON numbers decode to float64
			if s > 0 {
				sev = int(s)
			}
		case int:
			if s > 0 {
				sev = s
			}
		}
		matches = append(matches, &detectionrules.RuleMatch{
			RuleKey:  detectorKey("prevention_block"),
			RuleID:   "",
			RuleName: "プロセス実行ブロック（予防）",
			RuleType: "process_block",
			Severity: sev,
			Title:    "[BLOCKED] プロセス実行を阻止: " + proc,
			Description: fmt.Sprintf("エージェントがプロセスの実行を阻止しました (process=%s action=%s rule=%s pid=%v)",
				proc, action, ruleName, flatEvent["pid"]),
			MITRETags: []string{"T1059"}, // Execution (generic; the blocked technique varies)
		})
	}

	// Windows event-log clearing (agent-side: Security EID 1102 / System EID 104).
	// Clearing the audit log is a high-signal defense-evasion move that destroys
	// the very telemetry the rest of the pipeline relies on — attackers do it to
	// cover post-compromise tracks, and legitimate admins almost never clear the
	// Security log on a monitored endpoint. It had no detection consumer, so a
	// wipe was previously invisible. Surface it as T1070.001.
	if eventType == "eventlog_cleared" {
		channel, _ := flatEvent["channel"].(string)
		if channel == "" {
			channel = "不明"
		}
		user, _ := flatEvent["user"].(string)
		if user == "" {
			user = "不明"
		}
		matches = append(matches, &detectionrules.RuleMatch{
			RuleKey:     detectorKey("evasion_eventlog_cleared"),
			RuleID:      "",
			RuleName:    "防御回避: Windowsイベントログの消去",
			RuleType:    "eventlog_cleared",
			Severity:    8,
			Title:       "[EVASION] イベントログが消去されました: " + channel,
			Description: fmt.Sprintf("%s のイベントログが消去されました (実行ユーザー=%s)。監査証跡の破壊による痕跡隠蔽の疑い。", channel, user),
			MITRETags:   []string{"T1070.001"}, // Indicator Removal: Clear Windows Event Logs
		})
	}

	// Windows service installation (agent-side: System EID 7045). Installing a
	// service is the classic PsExec / Cobalt Strike lateral-movement + persistence
	// primitive (T1543.003). Legitimate software installs services too, so this
	// only alerts when the service binary looks malicious — a LOLBin/script host,
	// an encoded command, or a binary dropped in a world-writable/temp directory —
	// keeping benign Program Files service installs quiet.
	if eventType == "service_installed" {
		svc, _ := flatEvent["service_name"].(string)
		img, _ := flatEvent["image_path"].(string)
		if reason := suspiciousServiceImage(img); reason != "" {
			if svc == "" {
				svc = "不明"
			}
			matches = append(matches, &detectionrules.RuleMatch{
				RuleKey:     detectorKey("persist_service_install"),
				RuleID:      "",
				RuleName:    "永続化/横展開: 不審なサービスのインストール",
				RuleType:    "service_installed",
				Severity:    8,
				Title:       "[PERSIST] 不審なサービスがインストールされました: " + svc,
				Description: fmt.Sprintf("サービス '%s' がインストールされました (ImagePath=%s)。%s。PsExec/Cobalt Strike 等の横展開・永続化の疑い。", svc, img, reason),
				MITRETags:   []string{"T1543.003"}, // Create or Modify System Process: Windows Service
			})
		}
	}

	// Removable-device connection (agent-side device collector). A removable drive
	// or USB device attaching to a monitored endpoint is the vector for malware
	// replication (T1091), hardware implants (T1200), and USB exfiltration
	// (T1052.001). The event was collected but previously dropped at ingestion, so
	// nothing surfaced. Only "connected" is actionable (a disconnect is not a
	// threat), and we gate on device class to keep FP low: mass storage is the
	// higher-signal exfil/replication vector; a bare USB attach is informational
	// hardware-addition telemetry. Input (keyboard/mouse) and network devices are
	// too noisy/benign to alert on.
	if eventType == "device_event" {
		action, _ := flatEvent["action"].(string)
		devType, _ := flatEvent["type"].(string)
		if action == "connected" && (devType == "storage" || devType == "usb") {
			name, _ := flatEvent["name"].(string)
			if name == "" {
				name = "不明なデバイス"
			}
			vid, _ := flatEvent["vendor_id"].(string)
			pid, _ := flatEvent["product_id"].(string)
			sev := 3 // bare USB attach: informational hardware-addition telemetry
			if devType == "storage" {
				sev = 5 // removable storage: the replication / USB-exfil vector
			}
			matches = append(matches, &detectionrules.RuleMatch{
				RuleKey:  detectorKey("removable_device"),
				RuleID:   "",
				RuleName: "リムーバブルデバイスの接続",
				RuleType: "device_event",
				Severity: sev,
				Title:    "[DEVICE] リムーバブルデバイスが接続されました: " + name,
				Description: fmt.Sprintf("デバイス '%s' (type=%s vendor=%s product=%s) が接続されました。リムーバブルメディア経由の感染拡大(T1091)/USBデータ持ち出し(T1052)の監視対象イベント。",
					name, devType, vid, pid),
				MITRETags: []string{"T1091", "T1200", "T1052.001"},
			})
		}
	}

	return matches
}

// suspiciousServiceImage returns a non-empty reason when a service's binary path
// matches a known-malicious shape (LOLBin/script host, encoded command, or a
// world-writable/temp drop location), or "" when it looks like a normal install.
func suspiciousServiceImage(imagePath string) string {
	if strings.TrimSpace(imagePath) == "" {
		return "ImagePath が空"
	}
	lower := strings.ToLower(imagePath)

	for _, frag := range []string{"-enc", "-encodedcommand", "-e ", "iex", "downloadstring", "frombase64string", "invoke-expression"} {
		if strings.Contains(lower, frag) {
			return "エンコード/難読化されたコマンドをサービスバイナリに指定"
		}
	}
	// Compare the service binary's basename (the first token of ImagePath, minus
	// any directory and surrounding quotes) against the LOLBin/script-host set —
	// so both "C:\Windows\System32\cmd.exe" and a bare "rundll32.exe ..." match.
	switch serviceImageBase(lower) {
	case "cmd.exe", "powershell.exe", "pwsh.exe", "rundll32.exe", "regsvr32.exe",
		"mshta.exe", "wscript.exe", "cscript.exe", "msbuild.exe", "installutil.exe":
		return "LOLBin/スクリプトホストをサービスバイナリに指定"
	}
	for _, ext := range []string{".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta"} {
		if strings.HasSuffix(strings.TrimRight(lower, `" `), ext) {
			return "スクリプトファイルをサービスバイナリに指定"
		}
	}
	// Microsoft Defender installs its own service from a VERSIONED directory under
	// ProgramData, so `\programdata\` below matched it — and matched it again on
	// every platform update, since the version is part of the path and each new
	// version reads as a brand-new service binary. Measured on the live fleet:
	// 6,168 alerts, all "Microsoft Defender Core Service" from two paths, the
	// single largest false-positive source in the queue after the macOS Sigma
	// rule.
	//
	// Exempting the directory alone would hand an attacker a writable-looking
	// path that is never inspected, so the basename must be Defender's too. This
	// deliberately sits AFTER the encoded-command, LOLBin and script checks: a
	// powershell.exe or an -enc payload registered from that directory still
	// alerts. Only the "which directory is it in" heuristic is waived.
	if isDefenderPlatformService(lower) {
		return ""
	}
	for _, dir := range []string{`\temp\`, `\tmp\`, `\appdata\`, `\users\public\`, `\programdata\`, `\windows\temp\`, `\downloads\`} {
		if strings.Contains(lower, dir) {
			return "書込可能/一時ディレクトリからサービスを起動"
		}
	}
	return ""
}

// isDefenderPlatformService reports whether a service ImagePath is one of
// Microsoft Defender's own binaries running from its versioned platform
// directory (C:\ProgramData\Microsoft\Windows Defender\Platform\<version>\).
// Takes an already-lowercased ImagePath.
func isDefenderPlatformService(lowerImagePath string) bool {
	if !strings.Contains(lowerImagePath, `\programdata\microsoft\windows defender\platform\`) {
		return false
	}
	// serviceImageBase splits an unquoted ImagePath at the first space, and this
	// path always contains one ("Windows Defender"), so it alone would only
	// recognise the quoted spelling. Windows does quote a path with spaces — the
	// measured alerts all did — but match the bare spelling too rather than let
	// the FP come back through a registration that skipped the quotes. The
	// whole-string suffix keeps trailing junk (…\MsMpEng.exe.evil.exe) out.
	base := serviceImageBase(lowerImagePath)
	trimmed := strings.Trim(strings.TrimSpace(lowerImagePath), `"`)
	for _, name := range []string{"mpdefendercoreservice.exe", "msmpeng.exe", "nissrv.exe", "mpcmdrun.exe"} {
		if base == name || strings.HasSuffix(trimmed, `\`+name) {
			return true
		}
	}
	return false
}

// serviceImageBase returns the lowercased basename of a service ImagePath's
// executable: the first whitespace-separated token, unquoted, minus its
// directory. e.g. `"c:\windows\system32\cmd.exe" /c x` → "cmd.exe".
func serviceImageBase(lowerImagePath string) string {
	s := strings.TrimSpace(lowerImagePath)
	if s == "" {
		return ""
	}
	if s[0] == '"' {
		if end := strings.IndexByte(s[1:], '"'); end >= 0 {
			s = s[1 : end+1]
		} else {
			s = s[1:]
		}
	} else if i := strings.IndexAny(s, " \t"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexAny(s, `\/`); i >= 0 {
		s = s[i+1:]
	}
	return s
}

// iocSeverity weights an IOC alert's severity by its multi-source reputation:
// a high-confidence indicator (corroborated by multiple feeds) is bumped one
// level so it ranks above a single-source hit of the same base severity.
func iocSeverity(ioc IOCRecord) int {
	sev := ioc.Severity
	if ioc.Confidence >= 75 && sev < 10 {
		sev++
	}
	return sev
}

// sourceLabel normalizes a match's RuleType into a non-empty metric label so the
// AlertInsertFailures counter never carries an empty source.
func sourceLabel(ruleType string) string {
	if ruleType == "" {
		return "unknown"
	}
	return ruleType
}

func (e *Engine) processMessage(ctx context.Context, msg jetstream.Msg) error {
	return e.processEventData(ctx, msg.Data())
}

// consumerLagInterval is how often the detection consumer's pending count is
// sampled for the backpressure metric.
const consumerLagInterval = 30 * time.Second

// EventTypeNetworkClose は接続の終わりのイベント種別（ingestion の
// eventTypeString が EVENT_TYPE_NETWORK_CLOSE から作る）。bytes_sent / bytes_recv に
// その接続の合計が載る。network（始まり）とは別の種別なので、network を
// 1 接続 1 件で数える検知には入らない。
//
// engine_stateful.go（継ぎ目）から移した。processEventData（ここ）が読むので、
// 継ぎ目の内側に置くと公開版（継ぎ目を no-op に差し替える）がビルドできない。
const EventTypeNetworkClose = "network_close"

// monitorConsumerLag periodically samples the JetStream detection consumer's
// pending (undelivered) message count into edr_detection_consumer_pending until
// ctx is cancelled. A growing value is backpressure — detection is not keeping up
// with ingestion — which precedes an outright pipeline stall.
func (e *Engine) monitorConsumerLag(ctx context.Context, consumer jetstream.Consumer) {
	ticker := time.NewTicker(consumerLagInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			info, err := consumer.Info(ctx)
			if err != nil {
				metrics.BackgroundFailed("consumer_lag", err, "consumer info の取得に失敗しました")
				continue
			}
			metrics.DetectionConsumerPending.Set(float64(info.NumPending))
		}
	}
}

// processEventData runs the full detection pipeline over one raw NormalizedEvent
// JSON payload. Split from processMessage (which only unwraps the JetStream
// envelope) so the end-to-end path — flatten → IOC/baseline/typedFindings/rules
// → real alert INSERT — is exercisable in tests without a live JetStream consumer.
func (e *Engine) processEventData(ctx context.Context, data []byte) error {
	var eventEnvelope EventEnvelope
	if err := json.Unmarshal(data, &eventEnvelope); err != nil {
		return fmt.Errorf("unmarshal event: %w", err)
	}
	metrics.EventsIngested.Add(1)
	// Dead-man's-switch: stamp the last-processed time so ops can alert when the
	// ingestion→NATS→detection pipeline silently stalls (process alive, no events).
	metrics.DetectionLastEventTimestamp.SetToCurrentTime()

	// Build flat map for sigma evaluation
	flatEvent := eventEnvelope.FlatMap()

	// De-obfuscate the command line before any matcher sees it, so the detection
	// server's DB Sigma rules, IOC matcher and the SequenceEngine (kill-chain /
	// burst correlation) are all robust to caret/quote/backtick obfuscation and
	// encoded-PowerShell payloads — the same pre-pass the API pipeline applies
	// (commandline_normalize.go). Appends, never replaces, so no rule regresses.
	normalizeCommandLine(flatEvent)

	// Every stateful rate/burst detector below must be scored on the time the
	// event ACTUALLY HAPPENED, not on when we got around to processing it. Using
	// the wall clock breaks them whenever ingestion is not real time — an engine
	// restart replaying the JetStream backlog, a redelivery after AckWait, or an
	// agent that buffered offline and flushed on reconnect. In those cases hours
	// of events are all stamped "now", collapse into a single instant, and every
	// rate threshold trips at once. Observed live: an OFFLINE Windows host emitted
	// a steady stream of "60 files destroyed in 5 seconds" ransomware alerts for
	// hours while its buffered events were replayed. The envelope carries the
	// real timestamp; use it, falling back to the clock only when absent.
	evTime := eventEnvelope.EventTime()

	// 接続の終わり（network_close）は通信量を見る検知だけに通す。
	//
	// 宛先・ポート・プロセスは同じ接続の始まり（network）で既に一度評価している。
	// ここで IOC・ルール・ビーコンに通すと、同じ接続でもう 1 回鳴る（IOC は
	// 5 分の重複除去の外で 2 件目になり、ビーコンは接続の長さと間隔が交互に並んで
	// 周期を見失う）。届く bytes_sent を読むのは状態保持型の exfilVol だけなので、
	// その束だけを通す。
	if eventEnvelope.Type == EventTypeNetworkClose {
		e.emitMatches(ctx, &eventEnvelope, flatEvent, e.observeStatefulDetectors(&eventEnvelope, flatEvent, evTime, nil))
		return nil
	}

	// ── IOC matching ─────────────────────────────────────────────
	if e.iocMatcher != nil {
		for _, hit := range e.iocMatcher.CheckAgentEvent(ctx, eventEnvelope.AgentID, flatEvent) {
			iocAlert := &StoredAlert{
				RuleKey:  detectorKey("ioc_match"),
				ID:       generateAlertID(),
				AgentID:  eventEnvelope.AgentID,
				Hostname: eventEnvelope.Hostname,
				OS:       eventEnvelope.Platform,
				// RuleID intentionally empty: alerts.rule_id is uuid-typed and
				// the previous "ioc-match" sentinel made the INSERT silently fail.
				// Rule identity is captured in RuleName.
				RuleName: "IOCマッチ: " + hit.IOC.Type,
				// title は store の定数から組み立てる。IOC とアラートを結ぶ
				// 手掛かりは title だけで、store.IOCStats / TopHits はこの
				// プレフィックスで突き合わせている (server-api 側は
				// IOCAlertTitlePrefixEN を使う)。直接書くとエラーにはならず
				// IOC 統計が黙って 0 になる。
				Severity: iocSeverity(hit.IOC),
				Status:   "open",
				Title:    store.IOCAlertTitlePrefixJA + hit.Value,
				Description: fmt.Sprintf("フィールド %s が既知の脅威インジケーター (%s) に一致しました。信頼度 %d/100。%s",
					hit.MatchedOn, hit.IOC.Type, hit.IOC.Confidence, hit.IOC.Description) + iocSourceNote(hit.IOC),
				MITRETech: "T1071", // C2/IOC matches often map to Application Layer Protocol
				// 鳴らしたイベント・その ID・発生時刻を emitMatches と同じく残す。以前は
				// どれも空で、IOC アラートからどの接続（どのプロセス）かを辿れなかった
				// （2026-11-04 検証EC2: 24 時間の IOC アラート 20 件がすべて raw_event NULL）。
				RawEvent:  iocMatchRawEvent(flatEvent, hit),
				EventIDs:  evidenceEventIDs(eventEnvelope.EventID),
				EventTime: envelopeEventTime(&eventEnvelope),
				CreatedAt: time.Now(),
				UpdatedAt: time.Now(),
			}
			// Check suppression rules before saving the alert
			if e.suppression != nil {
				if suppressed, ruleName, ruleID := e.suppression.IsSuppressed(iocAlert, SuppressionContextFrom(flatEvent)); suppressed {
					slog.Debug("IOCアラートが抑制されました", "rule", ruleName, "ioc_type", hit.IOC.Type, "value", hit.Value)
					e.noteSuppressionHit(ctx, ruleID)
					continue
				}
			}
			iocAlert.Source = AlertSourceIOC
			e.enrichAnomalyScore(ctx, iocAlert)
			if err := e.store.SaveAlert(ctx, iocAlert); err != nil {
				slog.Error("IOCアラートの保存に失敗しました", "error", err)
				metrics.AlertInsertFailures.WithLabelValues("ioc").Inc()
				continue
			}
			metrics.AlertsCreated.Add(1)
			iocMitre := "none"
			if iocAlert.MITRETech != "" {
				iocMitre = iocAlert.MITRETech
			}
			metrics.DetectionsByEngine.WithLabelValues("ioc", iocMitre).Inc()
			e.publishAlert(ctx, iocAlert)
			if e.notifier != nil && iocAlert.Severity >= 5 {
				safego.Go("detection.Engine.sendNotification", func() { e.sendNotification(ctx, iocAlert, nil) })
			}
			if e.playbooks != nil {
				e.playbooks.Run(ctx, iocAlert)
			}
			if (iocAlert.Severity >= e.config.AIAnalysisMinSeverity ||
				(e.config.AIAnalysisMinAnomalyScore > 0 && iocAlert.AnomalyScore >= e.config.AIAnalysisMinAnomalyScore)) &&
				e.aiAgent != nil {
				safego.Go("detection.Engine.runAIAnalysis", func() { e.runAIAnalysis(ctx, iocAlert, &eventEnvelope) })
			}
			slog.Info("IOC検出", "type", hit.IOC.Type, "value", hit.Value, "agent", eventEnvelope.AgentID)
		}
	}

	// ── ML behavioral analysis (process lineage + chain) ─────────────
	if e.behavioral != nil && eventEnvelope.Type == "process" {
		// 親は端末が生きているうちに解いた答え（parent_image。ingestion の
		// normalizeEventData が書く）を先に使う。ppid のキャッシュはその代わりで、
		// 相関の窓より前に起きた親を知らず、Windows では pid の使い回しで別の親を
		// 引くことがある。以前はここで parent_process しか見ておらず、端末の答えを
		// 捨てていた。名前だけの parent_name は、パスが分からないときに使う（下）。
		parentProc := firstNonEmpty(flatEvent, "parent_process", "parent_image")
		childProc, _ := flatEvent["process_name"].(string)
		if childProc == "" {
			childProc, _ = flatEvent["Image"].(string)
		}
		action, _ := flatEvent["action"].(string)

		// Extract PID/PPID for multi-hop chain analysis.
		var pid, ppid uint32
		if v, ok := flatEvent["pid"]; ok {
			switch n := v.(type) {
			case uint32:
				pid = n
			case float64:
				pid = uint32(n)
			case int:
				pid = uint32(n)
			}
		}
		if v, ok := flatEvent["ppid"]; ok {
			switch n := v.(type) {
			case uint32:
				ppid = n
			case float64:
				ppid = uint32(n)
			case int:
				ppid = uint32(n)
			}
		}
		cmdline, _ := flatEvent["command_line"].(string)

		slog.Info("behavioral process event",
			"agent", eventEnvelope.AgentID,
			"child", childProc,
			"pid", pid,
			"ppid", ppid,
			"action", action,
		)

		// Cache this process's FULL image path keyed by pid, so a later child event
		// can resolve its parent by PATH (ParentImage rules match '/nginx', '/tmp/…').
		// Done before the "existing" early-return so already-running parents are cached.
		if img, _ := flatEvent["Image"].(string); img != "" && pid != 0 {
			e.parents.record(eventEnvelope.AgentID, uint64(pid), img)
		}

		// "existing" events seed the chain cache without generating alerts.
		// They represent processes already running when the agent started.
		if action == "existing" && childProc != "" && pid != 0 {
			e.behavioral.Chain.Analyze(eventEnvelope.AgentID, pid, ppid, childProc, cmdline)
			return nil
		}

		// Resolve the parent from the PPID cache if not present in the event. Prefer
		// the full image PATH (parentResolver) so ParentImage path-pattern rules match;
		// fall back to the chain's basename when only that is known.
		if parentProc == "" && ppid != 0 {
			if pp := e.parents.lookup(eventEnvelope.AgentID, uint64(ppid)); pp != "" {
				parentProc = pp
			} else if pn, _ := flatEvent["parent_name"].(string); pn != "" {
				parentProc = pn
			} else {
				parentProc = e.behavioral.Chain.LookupName(eventEnvelope.AgentID, ppid)
			}
		}
		if parentProc == "" {
			// ppid が無い（0）ときも、端末が名前を付けていればそれを使う。
			parentProc, _ = flatEvent["parent_name"].(string)
		}

		// Expose the resolved parent name to the rule engine so Sigma ParentImage
		// rules can match (the RuleEngine maps ParentImage → parent_image_path).
		if parentProc != "" {
			if _, ok := flatEvent["parent_image_path"]; !ok {
				flatEvent["parent_image_path"] = parentProc
			}
		}

		if childProc != "" {
			detections := e.behavioral.ProcessEvent(eventEnvelope.AgentID, parentProc, childProc, pid, ppid, cmdline)
			for _, d := range detections {
				// 親子の系統（名前の組）は、同じ端末で同じ行が鳴るのを 1 時間に 1 件に
				// 間引く。この組は繰り返し起きる操作でもそのまま当たり、行ごとの重みを
				// 持たない（多段の系統は ppid の連鎖を見るので間引かない）。
				if d.Type == "suspicious_process_lineage" &&
					e.isDuplicateAlertWithin("lineage|"+eventEnvelope.AgentID+"|"+d.Details["rule"], lineageDedupWindow) {
					continue
				}
				ruleName := "ML行動分析: 不審なプロセス系統"
				mitre := "T1059"
				if d.Type == "suspicious_process_chain" {
					ruleName = "プロセスチェーン検知: " + d.Details["mitre"]
					mitre = d.Details["mitre"]
				}
				mlAlert := &StoredAlert{
					RuleKey:  detectorKey("process_chain"),
					Source:   AlertSourceProcessChain,
					ID:       generateAlertID(),
					AgentID:  eventEnvelope.AgentID,
					Hostname: eventEnvelope.Hostname,
					OS:       eventEnvelope.Platform,
					// RuleID intentionally empty: alerts.rule_id is uuid-typed;
					// chain rule identity is captured in RuleName and Description.
					RuleName:    ruleName,
					Severity:    severityStringToInt(d.Severity),
					Status:      "open",
					Title:       "不審なプロセス系統を検出: " + d.Message,
					Description: d.Message,
					MITRETech:   mitre,
					CreatedAt:   time.Now(),
					UpdatedAt:   time.Now(),
				}
				e.enrichAnomalyScore(ctx, mlAlert)
				if err := e.store.SaveAlert(ctx, mlAlert); err != nil {
					slog.Error("ML alert save failed", "error", err)
					metrics.AlertInsertFailures.WithLabelValues("chain").Inc()
					continue
				}
				metrics.AlertsCreated.Add(1)
				chainMitre := "none"
				if mitre != "" {
					chainMitre = mitre
				}
				metrics.DetectionsByEngine.WithLabelValues("chain", chainMitre).Inc()
				e.publishAlert(ctx, mlAlert)
				if e.notifier != nil && mlAlert.Severity >= 5 {
					safego.Go("detection.Engine.sendNotification", func() { e.sendNotification(ctx, mlAlert, nil) })
				}
				slog.Info("ML行動分析検知",
					"type", d.Type,
					"severity", d.Severity,
					"agent", eventEnvelope.AgentID,
					"parent", parentProc,
					"child", childProc,
					"chain", d.Details["chain"],
				)
			}

			// Per-agent behavioral baseline: flag a process never seen in this
			// agent's own history AND running from a suspicious drop/staging
			// directory. Gated + deduped (once per agent+process) + low severity to
			// avoid noise; independent of the rule/Sigma path. The raw image_path
			// (not the Sigma-normalized "Image", which may be a comm basename with a
			// prepended separator) drives the location gate in CheckProcessAnomaly.
			if e.baseline != nil && e.baselineAlerts && action != "existing" {
				imagePath, _ := flatEvent["image_path"].(string)
				if imagePath == "" {
					imagePath, _ = flatEvent["imagePath"].(string)
				}
				if anom := e.baseline.CheckProcessAnomaly(eventEnvelope.AgentID, childProc, imagePath); anom != nil &&
					e.markBaselineSeen(eventEnvelope.AgentID+"|"+childProc) {
					baAlert := buildBaselineAlert(anom, eventEnvelope.AgentID,
						eventEnvelope.Hostname, eventEnvelope.Platform, childProc, flatEvent)
					e.enrichAnomalyScore(ctx, baAlert)
					if err := e.store.SaveAlert(ctx, baAlert); err != nil {
						slog.Error("baseline alert save failed", "error", err)
						metrics.AlertInsertFailures.WithLabelValues("baseline").Inc()
					} else {
						metrics.AlertsCreated.Add(1)
						metrics.DetectionsByEngine.WithLabelValues("baseline", "T1059").Inc()
						e.publishAlert(ctx, baAlert)
						slog.Info("行動ベースライン検知: 未知プロセス",
							"agent", eventEnvelope.AgentID, "process", childProc)
					}
				}
			}
		}
	}

	// country_code の付与（engine_stateful.go）。ルール評価より前に走ることが必須。
	e.enrichCountryCode(eventEnvelope.Type, flatEvent)

	// Run detection rules
	matches, err := e.rules.EvaluateForTenantAt(ctx, flatEvent, e.ruleTenant(ctx, eventEnvelope.AgentID), eventEnvelope.Timestamp)
	if err != nil {
		return fmt.Errorf("rule evaluation: %w", err)
	}

	// Type/verdict-based detections (DNS heuristics, agent YARA/threat-intel
	// verdicts, memory & credential-access findings). Extracted as a pure function
	// over (eventType, flatEvent) so every source stays regression-testable —
	// guarding against the silent-break class found 2026-06 (non-UUID RuleID into
	// the uuid column, dropped field aliases). See engine_typed_findings_test.go.
	matches = append(matches, typedFindings(eventEnvelope.Type, flatEvent)...)

	// 状態保持型（レート・相関）検知器の束を通す（engine_stateful.go —— 公開版の継ぎ目）。
	matches = e.observeStatefulDetectors(&eventEnvelope, flatEvent, evTime, matches)

	e.emitMatches(ctx, &eventEnvelope, flatEvent, matches)
	return nil
}

// iocRawEvent は IOC アラートに残す生イベント（emitMatches と同じく flat のまま）。
func iocRawEvent(flatEvent map[string]interface{}) json.RawMessage {
	raw, err := json.Marshal(flatEvent)
	if err == nil {
		return raw
	}
	return nil
}

// iocMatchKey は IOC アラートの raw_event に、どの IOC に当たったかを置く鍵。
// 画面の「IOC マッチ」欄（frontend/app/alerts/[id]）がここを読む。以前はこの欄の
// 書き手が無く、IOC アラートでも常に「IOCマッチなし」と出ていた。
// 先頭の _ はイベント自身の項目と取り違えないため。
const iocMatchKey = "_ioc_match"

// iocMatchRawEvent は iocRawEvent に、当たった IOC（種別・値・照合した項目・配布元）を
// 足したもの。イベントの map は他の検知と共有しているので、写してから足す。
//
// value は IOC そのもの（一覧に載っている値）、observed はイベントで見えた値。
// ドメインの接尾辞・CIDR・URL の部分一致では両者が違う（evil.com の IOC に
// sub.evil.com が当たる）。一覧のどの行が鳴らしたかを辿るには前者が要る。
func iocMatchRawEvent(flatEvent map[string]interface{}, hit IOCMatch) json.RawMessage {
	ev := make(map[string]interface{}, len(flatEvent)+1)
	for k, v := range flatEvent {
		ev[k] = v
	}
	m := map[string]interface{}{
		"type":       hit.IOC.Type,
		"value":      hit.IOC.Value,
		"observed":   hit.Value,
		"matched_on": hit.MatchedOn,
		"severity":   hit.IOC.Severity,
		"confidence": hit.IOC.Confidence,
	}
	if hit.IOC.FeedHosts != "" {
		m["feed_hosts"] = strings.Split(hit.IOC.FeedHosts, ",")
	}
	ev[iocMatchKey] = m
	return iocRawEvent(ev)
}

// iocSourceNote は IOC アラートの説明文に添える出どころ（配布元のホスト名）。
// 配布元が分からない IOC（手入力・組み込み）では何も添えない。
//
// abuse.ch（Spamhaus）の商用条件は「警告に一致した 1 件を出すときは Source を添える」。
// 契約の有無にかかわらず、どの一覧が鳴らしたかは誤検知の切り分けに要る
// （2026-11-04 の Blocklist.de × Windows Update の誤検知は、説明文から一覧を辿れなかった）。
func iocSourceNote(rec IOCRecord) string {
	if rec.FeedHosts == "" {
		return ""
	}
	return "（出どころ: " + strings.ReplaceAll(rec.FeedHosts, ",", ", ") + "）"
}

// emitMatches turns rule matches into stored alerts for one event: dedup,
// suppression, persistence, publication, notification, rule-based response,
// playbooks and AI triage. Split out of processEventData so that a detector
// which decides LATER than the event that tripped it (the Windows file-burst
// grace, flushFileBursts) goes through exactly the same path.
func (e *Engine) emitMatches(ctx context.Context, env *EventEnvelope, flatEvent map[string]interface{}, matches []*detectionrules.RuleMatch) {
	eventEnvelope := *env
	rawEventJSON, _ := json.Marshal(flatEvent)

	for _, match := range matches {
		alert := &StoredAlert{
			ID:          generateAlertID(),
			AgentID:     eventEnvelope.AgentID,
			Hostname:    eventEnvelope.Hostname,
			OS:          eventEnvelope.Platform,
			RuleID:      match.RuleID,
			RuleKey:     ruleKeyOfMatch(match),
			RuleName:    match.RuleName,
			Severity:    match.Severity,
			AutoIsolate: match.AutoIsolate,
			Status:      "open",
			Title:       match.Title,
			Description: match.Description,
			RawEvent:    json.RawMessage(rawEventJSON),
			CreatedAt:   time.Now(),
			UpdatedAt:   time.Now(),
			EventIDs:    evidenceEventIDs(eventEnvelope.EventID),
			// 発生時刻を残す。CreatedAt は行を書いた時刻なので、検知が
			// 滞留するとずれる。実測 (検証EC2 2026-09-11) ではこの経路
			// ([BEHAVIORAL] 等) の 16.7% が 1〜4 時間ずれていた。
			// EventTime() は producer が時刻を送っていなければ現在時刻を
			// 返すので、その場合は保持しない (nil) —— 現在時刻で埋めると
			// 「知らない」が「たった今」に化ける。
			EventTime: envelopeEventTime(&eventEnvelope),
		}
		// Propagate MITRE ATT&CK techniques. The primary (most-specific, first)
		// technique → mitre_technique; the FULL set → ai_mitre_tags so a single
		// correlation alert (e.g. the discovery burst → T1033/T1057/T1082/…) is
		// credited for every technique it detected, not just the first tag.
		if len(match.MITRETags) > 0 {
			alert.MITRETech = match.MITRETags[0]
			alert.MITRETags = match.MITRETags
		}

		// Time-window dedup: collapse the same finding re-asserting on every event
		// (e.g. an exposed-RDP state condition matching each RDP flow) into one
		// alert per alertDedupWindow. Keyed on agent+title so distinct findings and
		// distinct correlation variants (e.g. "4段" vs "5段" kill-chain) stay separate.
		// Runs before suppression/save/response so duplicates skip the full pipeline,
		// matching AlertPipeline semantics.
		// A detector that reports a CHANGING set (see RuleMatch.DedupKey) adds it to
		// the key, so a report naming new findings is not collapsed into the previous
		// one. Empty DedupKey keeps the historical (agent, title) behaviour.
		dedupKey := alert.AgentID + "\x00" + alert.Title
		if match.DedupKey != "" {
			dedupKey += "\x00" + match.DedupKey
		}
		window := alertDedupWindow
		if match.DedupWindow > 0 {
			window = match.DedupWindow
		}
		if e.isDuplicateAlertWithin(dedupKey, window) {
			metrics.AlertsDeduped.WithLabelValues(sourceLabel(match.RuleType)).Inc()
			continue
		}

		// api の待機系が、このプロセスの止まっていた間に同じ事象を既に書いていれば
		// 2 本目は書かない（engine_stateful.go。台帳 P5-25）。
		if e.coveredByStandby(ctx, match, alert) {
			continue
		}

		// Our own containment changes the endpoint's firewall, which the
		// firewall-modification rules then detect. See
		// self_remediation_suppression.go.
		if e.selfRemediation.IsSelfInflicted(ctx, alert) {
			continue
		}

		// Check suppression rules before saving
		if e.suppression != nil {
			if suppressed, ruleName, ruleID := e.suppression.IsSuppressed(alert, SuppressionContextFrom(flatEvent)); suppressed {
				slog.Debug("アラートが抑制されました", "suppression_rule", ruleName, "rule", match.RuleName, "agent", alert.AgentID)
				e.noteSuppressionHit(ctx, ruleID)
				continue
			}
		}

		// Save initial alert
		//
		// 出自を残す。metrics には sourceLabel で同じ値を入れているのに、
		// **保存する行には入れていなかった**ため、DB 側では全部 'custom' に
		// 見えていた。指標と行で違う語彙を使わないよう、同じ関数を通す。
		alert.Source = sourceLabel(match.RuleType)
		e.enrichAnomalyScore(ctx, alert)
		if err := e.store.SaveAlert(ctx, alert); err != nil {
			slog.Error("save alert failed", "error", err, "source", match.RuleType, "rule", match.RuleName)
			metrics.AlertInsertFailures.WithLabelValues(sourceLabel(match.RuleType)).Inc()
			continue
		}
		metrics.AlertsCreated.Add(1)

		// Per-engine detection counter for dashboards (which layers actually fire).
		engineLabel := match.RuleType
		if engineLabel == "" {
			engineLabel = "unknown"
		}
		mitreLabel := "none"
		if alert.MITRETech != "" {
			mitreLabel = alert.MITRETech
		}
		metrics.DetectionsByEngine.WithLabelValues(engineLabel, mitreLabel).Inc()

		// Forward to SIEM targets asynchronously
		if e.siemForwarder != nil {
			payload := &SIEMAlertPayload{
				ID:             alert.ID,
				AgentID:        alert.AgentID,
				Hostname:       alert.Hostname,
				OS:             alert.OS,
				RuleName:       alert.RuleName,
				Severity:       alert.Severity,
				Status:         alert.Status,
				MITRETechnique: alert.MITRETech,
				CreatedAt:      alert.CreatedAt,
				RuleKey:        store.ResolveAlertRuleKey(alert.RuleKey, alert.RuleID),
			}
			safego.Go("detection.Engine.siemForward", func() { e.siemForwarder.Forward(context.Background(), payload) })
		}

		// Publish initial alert to NATS for WebSocket broadcast
		e.publishAlert(ctx, alert)

		// Send external notifications (email/Slack/webhook) for high severity
		if e.notifier != nil && alert.Severity >= 5 {
			safego.Go("detection.Engine.sendNotification", func() { e.sendNotification(ctx, alert, nil) })
		}

		// Apply rule-based auto-response (fast, no AI)
		e.applyRuleBasedResponse(ctx, alert, &eventEnvelope, match)

		// Execute matching response playbooks
		if e.playbooks != nil {
			e.playbooks.Run(ctx, alert)
		}

		// Trigger AI analysis for high-severity events, OR for high behavioral-
		// anomaly alerts when an anomaly threshold is configured (ML-guided triage).
		// AIAnalysisMinAnomalyScore defaults to 0 = disabled, so this adds no AI
		// cost unless an operator opts in by setting a threshold (>0).
		shouldAnalyze := match.Severity >= e.config.AIAnalysisMinSeverity ||
			(e.config.AIAnalysisMinAnomalyScore > 0 && alert.AnomalyScore >= e.config.AIAnalysisMinAnomalyScore)

		if shouldAnalyze && e.aiAgent != nil {
			safego.Go("detection.Engine.runAIAnalysis", func() { e.runAIAnalysis(ctx, alert, &eventEnvelope) })
		}
	}
}

// applyRuleBasedResponse executes immediate auto-response based on rule config
// (without waiting for AI analysis).
// enrichAnomalyScore updates the per-agent behavioral profile (UEBA) from this
// alert and stamps the alert with the entity's current anomaly score (0–1),
// populating the previously-unused StoredAlert.AnomalyScore / alerts.anomaly_score.
// This turns each alert from a bare rule verdict into "…and this agent is N%
// anomalous", accumulating off-hours / privilege-escalation / exfil / volume
// signals across alerts (the UEBA + Isolation Forest were trained but never
// consulted on live events). Lightweight, no AI cost (AI gating uses severity,
// not anomaly score). No-op if the behavioral engine is absent or the score was
// already set (e.g. by a dedicated ML path).
func (e *Engine) enrichAnomalyScore(ctx context.Context, alert *StoredAlert) {
	if alert == nil || alert.AgentID == "" || alert.AnomalyScore != 0 {
		return
	}
	if e.behavioral == nil || e.behavioral.UEBA == nil {
		return
	}
	ts := alert.CreatedAt
	if ts.IsZero() {
		ts = time.Now()
	}
	// 特徴量の作り方は起動時の作り直し (WarmUpUEBAProfiles) と共有します。
	// ここに直書きすると、作り直し側に写しができて片方だけ直る日が来ます。
	feat := uebaRiskFeatures(alert.MITRETech, alert.Title, ts)
	e.behavioral.UEBA.UpdateProfileAt(alert.AgentID, "agent", feat, ts)
	risk := e.behavioral.UEBA.GetRiskScore(alert.AgentID) // 0-100
	alert.AnomalyScore = risk / 100.0
	alert.AnomalySource = AnomalySourceUEBA
	// Standalone UEBA anomaly alert (opt-in): when the entity's accumulated
	// behavioral risk crosses the configured threshold, raise a dedicated triage
	// alert regardless of which signature drove this update. No-op when disabled.
	e.maybeEmitUEBAAnomaly(ctx, alert, risk, ts)
}

// maybeEmitUEBAAnomaly raises a standalone behavioral-anomaly alert when the entity's
// UEBA risk score (0-100) is at or above the configured UEBAAnomalyThreshold. Opt-in:
// a threshold of 0 disables it. Deduped per agent (via the shared alert-dedup window)
// so a persistently anomalous entity yields one alert per window, not a storm. It is
// independent of signature matches — surfacing insider-threat / compromised-account
// patterns that no individual rule fires on.
func (e *Engine) maybeEmitUEBAAnomaly(ctx context.Context, src *StoredAlert, risk float64, ts time.Time) {
	if e.config.UEBAAnomalyThreshold <= 0 || risk < e.config.UEBAAnomalyThreshold || src == nil || src.AgentID == "" {
		return
	}
	if e.store == nil || e.isDuplicateAlert("ueba-anomaly|"+src.AgentID) {
		return
	}
	sev := 6
	if risk >= 90 {
		sev = 8
	} else if risk >= 75 {
		sev = 7
	}
	alert := &StoredAlert{
		RuleKey:  detectorKey("ueba_risk"),
		Source:   AlertSourceUEBA,
		ID:       generateAlertID(),
		AgentID:  src.AgentID,
		Hostname: src.Hostname,
		OS:       src.OS,
		// RuleID intentionally empty: alerts.rule_id is uuid-typed and this is a
		// scorer-emitted finding, not a DB rule.
		RuleName: "UEBA行動異常: 累積リスクスコア閾値超過",
		Severity: sev,
		Status:   "open",
		Title:    fmt.Sprintf("[UEBA] エンティティの行動リスクが高水準 (スコア %d/100)", int(risk)),
		Description: fmt.Sprintf("エージェント %s の累積行動リスクスコアが %d に達し、設定閾値 %d を超過しました。個々のルールには現れないインサイダー脅威/侵害アカウントの兆候を示します。",
			src.AgentID, int(risk), int(e.config.UEBAAnomalyThreshold)),
		MITRETech:     "T1078",
		MITRETags:     []string{"T1078"},
		AnomalyScore:  risk / 100.0,
		AnomalySource: AnomalySourceUEBA,
		CreatedAt:     ts,
		UpdatedAt:     ts,
	}
	// ctx を引数で受けるのは、ここが DB に書くからです（migration 453 以降、
	// 名乗らない接続の INSERT は RLS に拒まれます）。呼び出し元の
	// enrichAnomalyScore も同じ理由で ctx を通しています。
	if err := e.store.SaveAlert(ctx, alert); err != nil {
		slog.Error("UEBA anomaly alert save failed", "error", err)
	}
}

func (e *Engine) applyRuleBasedResponse(ctx context.Context, alert *StoredAlert, evt *EventEnvelope, match *detectionrules.RuleMatch) {
	if !e.config.AutoResponseEnabled {
		return
	}

	// Auto-isolation is authorised by ANY of three sources:
	//
	//  1. The DB rule the alert came from (rules.auto_isolate), looked up by ID.
	//  2. The match itself (RuleMatch.AutoIsolate), set by the stateful correlators.
	//  3. The stored alert's own flag (StoredAlert.AutoIsolate), which carries the
	//     match's intent when the alert reaches here without its RuleMatch.
	//
	// Only (1) used to be consulted, and it is reachable only when alert.RuleID
	// identifies a loaded DB rule. The correlators — ransomware_correlator,
	// c2_correlator, process_threat_correlator — all emit RuleID:"" because they
	// are code, not rows, so GetRule("") returned nil and this function returned
	// before ever reading their AutoIsolate flag. Every one of them sets
	// AutoIsolate:true at severity 10 on a multi-signal confirmation (the
	// pre-encryption ransomware sequence, a C2 channel confirmed on ≥N orthogonal
	// axes, an implant showing both host-compromise behaviour and C2 on one PID) —
	// precisely the cases where isolation is meant to be automatic, and precisely
	// the cases that never fired. Honour those decisions, while keeping the
	// DB-rule path intact.
	//
	// This deliberately has no switch of its own. An earlier version of this fix put
	// heuristic isolation behind an off-by-default AUTO_ISOLATE_HEURISTIC, on the
	// reasoning that isolation is not reversible from the outside. That was the wrong
	// shape: a response that looks wired but is inert unless someone finds an
	// undocumented env var is the same defect this function had in the first place,
	// just spelled differently. The operator's opt-in is already three controls deep —
	// AutoResponseEnabled, AutoIsolateSeverityThreshold, and the exemption list below,
	// on top of the Gatekeeper's own safety valves.
	autoIsolate := alert.AutoIsolate || (match != nil && match.AutoIsolate)
	ruleLabel := alert.RuleName

	e.mu.RLock()
	rule := e.rules.GetRule(alert.RuleID)
	e.mu.RUnlock()

	if rule != nil && rule.AutoIsolate {
		autoIsolate = true
		ruleLabel = rule.Name
	}

	// Immediate isolation for critical rules
	threshold := e.config.AutoIsolateSeverityThreshold
	if autoIsolate && alert.Severity >= threshold {
		// The DB-rule path guaranteed a non-nil isolator implicitly (a loaded rule
		// meant a fully wired engine); the correlator path does not, so check.
		if e.isolator == nil {
			return
		}

		// 除外（AUTO_ISOLATE_EXEMPT）の判定はここでは行わない。Gatekeeper が同じ
		// isolation.IsExempt で判定し、しかも suppress として response_actions に
		// outcome=exempt を残す。
		//
		// 以前はここに同じ検査があり、「Gatekeeper の安全弁は VOLUME を縛るだけ
		// なので、対象から外す判断はこちらに置く」と説明していた。その前提は
		// 既に成り立っていない — Gatekeeper は除外を冷却期間・時間あたり上限より
		// 前に見る。残っていたのは重複だけで、しかもこちらが先に return するため
		// 記録つきの判定に到達せず、「除外された端末では隔離条件を満たした事実が
		// DB に一切残らない」状態を作っていた。ドライランを外す前の見積りが
		// 除外ホスト分だけ構造的に欠けるため、実害がある
		// （docs/results/live-20260818-auto-isolate-rule-inventory.md §4-1）。
		//
		// 安全弁（冷却期間・時間あたり上限・ドライラン）と response_actions への
		// 記録は Gatekeeper が行う。ここで判断を重ねない。severity は検知器が
		// 自分で決める値なので、誤検知が 10 を出せばここには必ず到達する。
		//
		// Hostname は必ず載せる。AUTO_ISOLATE_EXEMPT はホスト名でも書けるので、
		// これが空だと Gatekeeper 側は HostnameResolver に頼ることになり、
		// resolver を構成し忘れた環境で除外が黙って効かなくなる。
		reason := fmt.Sprintf("ルールベース自動隔離: %s (重大度: %d)", ruleLabel, alert.Severity)
		res, err := e.isolator.Isolate(ctx, isolation.Request{
			AgentID:  alert.AgentID,
			Hostname: alert.Hostname,
			Reason:   reason,
			AlertID:  alert.ID,
			Origin:   isolation.OriginRule,
			Label:    ruleLabel,
		})
		if err != nil {
			slog.Error("auto isolate failed", "agent", alert.AgentID, "error", err)
			return
		}
		if res.Outcome.Executed() {
			e.logAction(ctx, alert.ID, alert.AgentID, "isolate", "", reason, "auto_rule", true, "")
		}
	}
}

// runAIAnalysis sends the alert to Claude for deep analysis.
func (e *Engine) runAIAnalysis(ctx context.Context, stored *StoredAlert, evt *EventEnvelope) {
	aiCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()

	alert := &Alert{
		ID:                  stored.ID,
		AgentID:             stored.AgentID,
		Hostname:            stored.Hostname,
		OS:                  stored.OS,
		RuleName:            stored.RuleName,
		Severity:            stored.Severity,
		DetectedAt:          stored.CreatedAt,
		AnomalyScore:        0,
		TriggerEvent:        evt.FlatMap(),
		RelatedEvents:       nil,
		AutoResponseEnabled: e.config.AutoResponseEnabled,
	}

	analysis, err := e.aiAgent.AnalyzeThreat(aiCtx, alert)
	if errors.Is(err, aiconsent.ErrNotConsented) {
		// 同意が無いので送らなかった。edr_ai_external_withheld_total に数えてある。
		// 失敗ではないので BackgroundFailed には入れない（入れると、同意しない
		// 正当な運用が「背景処理の失敗」として鳴り続ける）。
		return
	}
	if err != nil {
		metrics.BackgroundFailed("detection_ai", err, "AI analysis failed", "alert", stored.ID)
		return
	}

	// Update alert with AI analysis
	updatedStatus := "open"
	if analysis.IsFalsePositive {
		updatedStatus = "false_positive"
	} else if analysis.IsThreat && analysis.Severity >= 7 {
		updatedStatus = "investigating"
	}

	if err := e.store.UpdateAlert(aiCtx, stored.ID, AlertUpdate{
		Status:     &updatedStatus,
		AIAnalysis: analysis,
		UpdatedAt:  time.Now(),
	}); err != nil {
		slog.Error("update alert with AI analysis failed", "alert", stored.ID, "error", err)
	}

	// Publish updated alert for real-time dashboard refresh
	stored.AIAnalysis = analysis
	stored.Status = updatedStatus
	e.publishAlert(aiCtx, stored)

	// Re-notify with AI enrichment (skip false positives).
	// Use a fresh background context: aiCtx is cancelled by defer when this function
	// returns, which would kill the goroutine's HTTP/SMTP call mid-flight.
	if e.notifier != nil && !analysis.IsFalsePositive {
		safego.Go("detection.Engine.sendNotification", func() { e.sendNotification(context.Background(), stored, analysis) })
	}

	slog.Info("AI analysis complete",
		"alert", stored.ID,
		"is_threat", analysis.IsThreat,
		"severity", analysis.Severity,
		"confidence", analysis.Confidence,
	)
}

// sendNotification fans out an alert to external channels (email/Slack/webhook).
// analysis may be nil for initial (pre-AI) notifications.
func (e *Engine) sendNotification(ctx context.Context, alert *StoredAlert, analysis *ThreatAnalysis) {
	n := &notification.AlertNotification{
		AlertID:   alert.ID,
		Title:     alert.Title,
		Severity:  alert.Severity,
		Status:    alert.Status,
		Hostname:  alert.Hostname,
		OS:        alert.OS,
		RuleName:  alert.RuleName,
		CreatedAt: alert.CreatedAt,
	}

	if analysis != nil {
		n.Summary = analysis.Summary
		isThreat := analysis.IsThreat
		n.AIIsThreat = &isThreat
	}

	notifyCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	e.notifier.Notify(notifyCtx, n)
}

func (e *Engine) publishAlert(ctx context.Context, alert *StoredAlert) {
	if e.nats == nil {
		return // NATS not wired (e.g. unit tests exercising the detection path only)
	}
	data, _ := json.Marshal(alert)
	if err := e.nats.Publish("alerts."+alert.ID, data); err != nil {
		slog.Warn("publish alert failed", "error", err)
	}
}

func (e *Engine) logAction(ctx context.Context, alertID, agentID, actionType, target, reason, executedBy string, success bool, errMsg string) {
	_ = e.store.SaveResponseAction(ctx, &ResponseActionLog{
		ID:         generateAlertID(),
		AlertID:    alertID,
		AgentID:    agentID,
		ActionType: actionType,
		Target:     target,
		Reason:     reason,
		ExecutedBy: executedBy,
		Success:    success,
		Error:      errMsg,
		ExecutedAt: time.Now(),
	})
}

// EventEnvelope is the canonical normalized event schema shared between
// the ingestion service (publisher) and the detection engine (consumer).
// JSON tags MUST match NormalizedEvent in ingestion/handler.go exactly.
type EventEnvelope struct {
	AgentID  string `json:"agent_id"`
	Hostname string `json:"hostname"`
	Platform string `json:"platform"`
	Type     string `json:"type"`
	// EventID is the events.event_id of the row ingestion persisted this event as.
	// Empty when the publisher predates the field; treat that as "unknown", never
	// as an error.
	EventID   string    `json:"event_id,omitempty"`
	Timestamp time.Time `json:"timestamp"`
	// Data holds the JSON-encoded proto Event; unmarshaled on demand for rule evaluation.
	Data json.RawMessage `json:"data"`
}

// envelopeEventTime は保存用の発生時刻を返す。producer が時刻を送って
// いなければ nil。EventEnvelope.EventTime() は検知器の採点用に現在時刻へ
// フォールバックするが、**保存では埋めてはいけない** —— 「発生時刻を
// 知らない」と「たった今起きた」は別の事実で、後者に倒すと画面が嘘をつく。
func envelopeEventTime(e *EventEnvelope) *time.Time {
	if e == nil {
		return nil
	}
	// ありえない時刻 (Unix epoch / 未来) も弾く。詳細は plausibleEventTime。
	return plausibleEventTime(e.Timestamp)
}

// EventTime returns the moment the event actually occurred on the endpoint, for
// scoring the stateful rate/burst detectors. Falls back to the wall clock only
// when the producer sent no timestamp — scoring a replayed backlog by wall clock
// squeezes hours of history into one instant and trips every rate threshold.
func (e *EventEnvelope) EventTime() time.Time {
	if !e.Timestamp.IsZero() {
		return e.Timestamp
	}
	return time.Now()
}

// FlatMap converts the envelope into a flat map[string]interface{} suitable
// for Sigma rule evaluation. It merges envelope-level fields (agent_id, platform)
// with the inner event data fields.
func (e *EventEnvelope) FlatMap() map[string]interface{} {
	// Start with envelope metadata
	flat := map[string]interface{}{
		"agent_id": e.AgentID,
		"hostname": e.Hostname,
		"platform": e.Platform,
		"type":     e.Type,
	}

	// Merge inner event data (JSON-encoded proto Event)
	if len(e.Data) > 0 {
		var inner map[string]interface{}
		if err := json.Unmarshal(e.Data, &inner); err == nil {
			mergeProtoEvent(flat, inner)
		}
	}
	return flat
}

// mergeProtoEvent flattens nested proto-JSON structures into the sigma flat map.
// Handles three formats:
//  1. protojson: {"process": {...}, "file": {...}, ...}
//  2. standard encoding/json of proto oneof: {"Payload": {"Process": {...}}}
//  3. normalizeEventData flat format: {"process_name": ..., "command_line": ..., ...}
func mergeProtoEvent(flat map[string]interface{}, inner map[string]interface{}) {
	// Format 1: protojson — lowercase sub-object key
	for _, key := range []string{"process", "file", "network", "dns", "registry", "auth"} {
		if sub, ok := inner[key].(map[string]interface{}); ok {
			for k, v := range sub {
				flat[k] = v
			}
			addSigmaAliases(flat)
			return
		}
	}
	// Format 2: standard encoding/json of proto oneof — {"Payload": {"Process": {...}}}
	if payload, ok := inner["Payload"].(map[string]interface{}); ok {
		for _, key := range []string{"Process", "File", "Network", "Dns", "Registry", "Auth"} {
			if sub, ok := payload[key].(map[string]interface{}); ok {
				for k, v := range sub {
					flat[k] = v
				}
				addSigmaAliases(flat)
				return
			}
		}
	}
	// Format 3: flat event (normalizeEventData or unknown) — copy directly
	for k, v := range inner {
		flat[k] = v
	}
	addSigmaAliases(flat)
}

// addSigmaAliases applies the canonical Sigma field-normalization to an event the
// detection engine flattened (DB / SigmaHQ-synced rules + IOC + SequenceEngine).
//
// It delegates to addPipelineSigmaAliases (alert_pipeline.go) so the detection
// server and the API AlertPipeline share ONE alias layer. Previously this was a
// separate, smaller map that omitted registry (TargetObject/Details/EventType),
// image_load (ImageLoaded/Signed/Signer), script (ScriptBlockText), the Hashes
// synthesis and the Image basename normalization — exactly the SigmaHQ sync
// categories (registry/image_load/powershell). The drift meant synced rules in
// those categories silently never matched on the detection server even when
// enabled. Unifying on the superset is the prerequisite for curate-enabling
// SigmaHQ rules (roadmap P1 Phase A).
func addSigmaAliases(flat map[string]interface{}) {
	addPipelineSigmaAliases(flat)
}

func generateAlertID() string {
	return uuid.New().String()
}

// severityStringToInt maps ML severity strings to integer severity levels.
func severityStringToInt(s string) int {
	switch s {
	case "critical":
		return 10
	case "high":
		return 8
	case "medium":
		return 5
	case "low":
		return 3
	default:
		return 5
	}
}

// benignLinuxTracerPrefixes are process comms (TASK_COMM_LEN=16, so comms are
// truncated to 15 chars) of system components that legitimately ptrace / read
// other processes' memory constantly on a normal Linux host. Prefix-matched so
// truncated comms (e.g. "landscape-sysin", "containerd-shim") and worker suffixes
// (e.g. "runc:[1:CHILD]") are covered. The Linux eBPF LSM ptrace_access_check
// sensor fires on all of these; without this allowlist they would drown real
// credential-dumping / injection in false positives.
var benignLinuxTracerPrefixes = []string{
	"systemd",    // journal, logind, udevd, oomd, resolved, networkd, PID1
	"runc",       // container runtime (incl. "runc:[1:CHILD]")
	"containerd", // containerd, containerd-shim*
	"dockerd", "docker-", "moby",
	"landscape", // landscape-sysinfo (Ubuntu telemetry)
	"snapd", "snap-",
	"polkitd", "packagekitd", "udevadm", "dbus-daemon",
	"kizashi-agent", // the EDR agent self (defence-in-depth; agent also self-excludes)
	"gmain", "gdbus", "pool-",
}

// ptraceModeIsAttach reports whether a "ptrace_mode=0x.." access mask has the
// PTRACE_MODE_ATTACH bit (0x02) set. ATTACH is required by the kernel to read
// another process's memory — process_vm_readv, open("/proc/<pid>/mem"), and
// PTRACE_ATTACH all go through ptrace_may_access with PTRACE_MODE_ATTACH_* — i.e.
// the actual credential-dump / injection primitive (mimikatz-linux, gdb, strace,
// procdump). READ-only accesses (/proc/<pid>/{stat,status,cmdline} that ps/top/
// pgrep issue for every pid) carry PTRACE_MODE_READ (0x01) WITHOUT the ATTACH bit
// (e.g. 0x0d = READ|NOAUDIT|FSCREDS) and are the benign /proc-enumeration firehose.
// Unparseable masks fail-open (keep alerting) so a format change never silently
// drops a real detection.
func ptraceModeIsAttach(accessMask string) bool {
	const ptraceModeAttach = 0x02
	v := strings.TrimSpace(strings.TrimPrefix(accessMask, "ptrace_mode="))
	n, err := strconv.ParseUint(v, 0, 64)
	if err != nil {
		return true // fail-open: unparseable → do not suppress
	}
	return n&ptraceModeAttach != 0
}

// isBenignLinuxTracer reports whether comm is a known-benign system tracer that
// should not by itself raise a credential-access alert.
func isBenignLinuxTracer(comm string) bool {
	c := strings.ToLower(strings.TrimSpace(comm))
	if c == "" || c == "不明" {
		return true // no attributable accessor — do not alert on the firehose
	}
	for _, p := range benignLinuxTracerPrefixes {
		if strings.HasPrefix(c, p) {
			return true
		}
	}
	return false
}

// benignMemoryRegionProcesses are long-running system daemons that routinely
// present an unbacked, NON-writable (r-x) executable region — typically a mapped
// shared object the memory scanner could not attribute to a file (overlay/deleted
// path), not floating code. Comms are TASK_COMM_LEN=16 (15 visible chars), so the
// entries are the truncated forms and matched by prefix. This only gates the WEAK
// signal (unbacked & !writable & !rwx & no YARA); an actual W^X region, a YARA hit,
// or the same finding in any process NOT on this list still alerts.
var benignMemoryRegionProcesses = []string{
	"unattended-upgr", // unattended-upgrades (Ubuntu automatic security updates)
	"networkd-dispat", // networkd-dispatcher
	"update-notifier",
	"update-manager",
	"cloud-init",
	"landscape-sysin", // landscape-sysinfo
	"apport",          // Ubuntu crash reporter
	"packagekitd",
	"fwupd", // firmware update daemon
}

// isBenignMemoryRegionProcess reports whether a process is a known-benign system
// daemon whose unbacked non-writable executable region is a scanner artifact, not
// injection. Used only to suppress the weak floating-code signal (see the memory
// branch in typedFindings).
// managedRuntimeJITDedupWindow folds the JIT-shaped memory class to one alert
// per agent per day (see the memory branch of typedFindings).
const managedRuntimeJITDedupWindow = 24 * time.Hour

// managedRuntimeJITProcesses are process images whose JIT allocates anonymous
// RWX pages by design. Windows PowerShell only: it runs on .NET Framework, whose
// code heap is RWX. Measured on ENDPOINT-02 (2026-09-30〜11-04): 330 RWX unbacked
// findings, every one powershell.exe. pwsh (.NET Core / W^X) is left out until
// it is measured to need it.
var managedRuntimeJITProcesses = []string{"powershell.exe", "powershell_ise.exe"}

// isManagedRuntimeJITProcess matches the process name exactly (case-insensitive,
// optional leading backslash or path), not by prefix: a lookalike such as
// "powershell.exe.bin" must not inherit the lower severity.
func isManagedRuntimeJITProcess(proc string) bool {
	c := strings.ToLower(strings.TrimSpace(proc))
	if i := strings.LastIndexAny(c, `\/`); i >= 0 {
		c = c[i+1:]
	}
	for _, p := range managedRuntimeJITProcesses {
		if c == p {
			return true
		}
	}
	return false
}

// securityCriticalModules are system DLLs whose code being made writable at run
// time is itself the finding: AMSI (amsi.dll), the script/code-integrity policy
// (wldp.dll), and the user-mode API and ETW layer that hooks and ETW-blinding
// patches target (ntdll.dll, kernelbase.dll, kernel32.dll).
var securityCriticalModules = map[string]bool{
	"amsi.dll": true, "wldp.dll": true,
	"ntdll.dll": true, "kernelbase.dll": true, "kernel32.dll": true,
}

func isSecurityCriticalModule(module string) bool {
	return securityCriticalModules[strings.ToLower(strings.TrimSpace(module))]
}

// isDotNetFrameworkCLR is clr.dll loaded from the .NET Framework directory. The
// path is checked so a binary that merely calls itself clr.dll elsewhere does
// not inherit the lower severity. The agent reports a device path
// (\Device\HarddiskVolume1\Windows\Microsoft.NET\Framework64\v4.0.30319\clr.dll).
func isDotNetFrameworkCLR(module, path string) bool {
	if !strings.EqualFold(strings.TrimSpace(module), "clr.dll") {
		return false
	}
	p := strings.ToLower(strings.ReplaceAll(path, "/", `\`))
	return strings.Contains(p, `\windows\microsoft.net\framework`)
}

func isBenignMemoryRegionProcess(proc string) bool {
	c := strings.ToLower(strings.TrimSpace(proc))
	if c == "" {
		return false // unattributable → do not suppress
	}
	c = strings.TrimPrefix(c, `\`) // agent sometimes prefixes Image with a backslash
	for _, p := range benignMemoryRegionProcesses {
		if strings.HasPrefix(c, p) {
			return true
		}
	}
	return false
}

// sensitiveCredTargetPrefixes are processes whose memory, if read by a
// non-allowlisted tracer, warrants a higher severity: they hold credentials or
// are security-critical.
var sensitiveCredTargetPrefixes = []string{
	"sshd", "ssh-agent", "gpg-agent", "gnome-keyring", "polkitd",
	"vaultd", "vault", "systemd-logind", "login", "sudo", "su",
	"kizashi-agent",
}

// isSensitiveCredTarget reports whether the accessed process is credential-bearing
// or security-critical.
func isSensitiveCredTarget(comm string) bool {
	c := strings.ToLower(strings.TrimSpace(comm))
	for _, p := range sensitiveCredTargetPrefixes {
		if strings.HasPrefix(c, p) {
			return true
		}
	}
	return false
}

// dnsAnswerIPs extracts the resolved IP strings from a flattened DNS event's "answers"
// field (a []interface{} of strings, per the agent's DNS telemetry). Used to feed C2
// fusion's raw-IP (S6) and DGA-association (S4) bookkeeping.
func dnsAnswerIPs(flatEvent map[string]interface{}) []string {
	raw, ok := flatEvent["answers"].([]interface{})
	if !ok || len(raw) == 0 {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, a := range raw {
		if s, ok := a.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

// detEnvInt reads a positive integer from the environment, falling back to def
// when the variable is unset, empty, non-numeric, or non-positive.
func detEnvInt(key string, def int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

// noteSuppressionHit records that a rule suppressed something, and reports if
// it could not.
//
// **1イベントごとです。** 呼び出し側は次のイベントなので、部品ごとの
// 件数が跡になります。落ちるとヒット0のまま残り、**実際は毎日抑制して
// いるルールが「もう要らない」と判断されます。**
//
// 切り出してあるのは、**通る木では `err != nil` のどちらの枝も通らない**
// からです —— `err != nil` を `err == nil` に反転する変異が、直接呼べる
// ようにするまで生き残りました（`suppression_hit_report_test.go`）。
func (e *Engine) noteSuppressionHit(ctx context.Context, ruleID string) {
	if e.suppressionHit == nil {
		return
	}
	if err := e.suppressionHit.IncrHitCount(ctx, ruleID); err != nil {
		metrics.BackgroundFailed("suppression_hit_count", err,
			"抑制ルールのヒット数を更新できませんでした。効いているルールが0件に見えます",
			"rule_id", ruleID)
	}
}
