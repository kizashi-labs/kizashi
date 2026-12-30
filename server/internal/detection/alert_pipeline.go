// Package detection — AlertPipeline subscribes to NATS event subjects and runs
// events through the SigmaEvaluator, IOCMatcher, and StatAnomalyDetector to
// generate alerts and UEBA anomaly records in real time.
package detection

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/edr-platform/server/internal/correlation"
	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/remediation"
	"github.com/edr-platform/server/internal/safego"
	"github.com/edr-platform/server/internal/store"
	"github.com/edr-platform/server/internal/wsbus"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

// ─── Pipeline ────────────────────────────────────────────────

// AlertPipeline subscribes to NATS event subjects and generates alerts using
// the detection engines wired into the pipeline.
type AlertPipeline struct {
	pool        *pgxpool.Pool
	nc          *nats.Conn
	sigma       *SigmaEvaluator
	ioc         *IOCMatcher // existing IOCMatcher from ioc_matcher.go
	anomaly     *StatAnomalyDetector
	remediation *remediation.Engine  // optional; wired via SetRemediationEngine
	corr        *correlation.Engine  // optional; wired via SetCorrelationEngine
	parents     *parentResolver      // resolves ParentImage from ppid for Sigma rules
	custom      *CustomRuleEvaluator // ユーザー定義ルール (custom_alert_rules)
	// suppression は運用者が作った抑制ルール。nil = 抑制無効。
	// server-detect (Engine) は最初からこれを見ていたが、こちら (server-api) は
	// 見ていなかった——SetSuppressionMatcher のコメントを参照。
	suppression    *SuppressionMatcher
	suppressionHit SuppressionHitCounter
	// selfRemediation drops alerts caused by our own containment. nil = disabled.
	selfRemediation *SelfRemediationSuppressor
	// notifier は外部チャンネルへの送信先。nil = 通知しない。
	// **ここが nil のまま出荷されていた** —— SetNotifier のコメントを参照。
	notifier AlertNotifier
	// notifyGate は重複排除と同じ群の 2 件目以降を続報に畳む。nil = 全件送る。
	notifyGate *notifyGate
	dedupMu    sync.Mutex
	dedupCache map[string]time.Time // key → last alert time
	// features は UEBA の特徴量状態 (時刻プロファイル / 時間窓カウンタ)。
	// 遅延生成する: テストが &AlertPipeline{pool: pool} で直接組み立てるため。
	featuresOnce sync.Once
	features     *uebaFeatures
	// rawEventEncoder は alerts.raw_event に入れる値を作る（テナント鍵での暗号化を含む）。
	// nil なら平文の JSON（store.AlertStore を暗号化なしで使うのと同じ）。
	rawEventEncoder RawEventEncoder
	// tenantOf は端末のテナントを引く（段階 2）。テナントの Sigma ルールがあるときだけ
	// 使う。nil ならテナントのルールはどれも当てない（共有のルールだけ）。
	tenantOf TenantResolver
	// standby は状態付き検知器の待機系（stateful_standby.go。台帳 P5-25）。
	// server-detect が止まっている間だけアラートを書く。nil = 無効。
	standby *statefulStandby
}

// SetTenantResolver はテナントの Sigma ルールを当てるための引き手を設定する（段階 2）。
func (p *AlertPipeline) SetTenantResolver(r TenantResolver) { p.tenantOf = r }

// sigmaTenant はこのイベントに当てるテナントを返す。テナントのルールが無ければ端末を
// 引かずに ""。引けなければ ""（共有のルールだけ。ほかのテナントのルールは当てない）。
func (p *AlertPipeline) sigmaTenant(ctx context.Context, event map[string]interface{}) string {
	agentID, _ := event["agent_id"].(string)
	if p.tenantOf == nil || agentID == "" || !p.sigma.HasTenantRules() {
		return ""
	}
	tenant, err := p.tenantOf(ctx, agentID)
	if err != nil {
		slog.Warn("alert_pipeline: 端末のテナントを引けません。共有のルールだけで評価します",
			"agent_id", agentID, "error", err)
	}
	return tenant
}

// customTenant はユーザー定義ルールを当てる端末のテナントを返す。
//
// sigmaTenant と違い、テナントのルールが無くても引く —— ユーザー定義ルールは
// **どれもテナントのもの**（migration 609）で、共有のルールが無いから。
// 引けなければ ""（どのルールも当てない。他社のルールを鳴らすより、鳴らない方を選ぶ）。
//
// 引けなかった誤りも返す。handleEvent はそれを一時失敗として再配信させる
// （ルールを当てないまま Ack すると、そのイベントの一致は失われる。見直し A5）。
func (p *AlertPipeline) customTenant(ctx context.Context, event map[string]interface{}) (string, error) {
	agentID, _ := event["agent_id"].(string)
	if p.tenantOf == nil || agentID == "" {
		return "", nil
	}
	tenant, err := p.tenantOf(ctx, agentID)
	if err != nil {
		// 当てなかったことを数で残す（ログ 1 行だと、ルールが鳴らない理由が外から見えない）。
		metrics.BackgroundFailed("alert_pipeline_custom_tenant", err,
			"alert_pipeline: 端末のテナントを引けません。ユーザー定義ルールはこの配信では当てません（再配信させます）",
			"agent_id", agentID)
		return "", err
	}
	return tenant, nil
}

// RawEventEncoder は、行のテナント（tenantID）の鍵で raw_event を書く値を作る。
type RawEventEncoder func(ctx context.Context, tenantID string, raw json.RawMessage) (*string, error)

// SetRawEventEncoder は raw_event の書き方を store.AlertStore と揃える。
// api では store.AlertStore.EncodeRawEvent を渡す（暗号化を有効にした環境で、
// この経路だけ平文で残すことにならないように）。
func (p *AlertPipeline) SetRawEventEncoder(enc RawEventEncoder) {
	p.rawEventEncoder = enc
}

// uebaFeatures returns the lazily-created UEBA feature state.
func (p *AlertPipeline) uebaFeatures() *uebaFeatures {
	p.featuresOnce.Do(func() { p.features = newUEBAFeatures() })
	return p.features
}

// NewAlertPipeline creates an AlertPipeline with freshly initialised detection engines.
// Call GetSigmaEvaluator() to obtain the SigmaEvaluator for rule loading before Start().
func NewAlertPipeline(pool *pgxpool.Pool, nc *nats.Conn) *AlertPipeline {
	p := &AlertPipeline{
		pool:       pool,
		nc:         nc,
		sigma:      NewSigmaEvaluator(),
		anomaly:    NewStatAnomalyDetector(),
		parents:    newParentResolver(),
		custom:     NewCustomRuleEvaluator(),
		dedupCache: make(map[string]time.Time),
		notifyGate: newPipelineNotifyGate(),
		// IOCMatcher is not wired here — the existing Engine already owns one.
		// AlertPipeline uses its own sigma + anomaly engines only.
	}
	p.standby = newStatefulStandby(p)
	return p
}

// SetSuppressionMatcher wires the operator-authored suppression rules into this
// pipeline. Call before Start(); nil disables suppression.
//
// ★ これが無いと、運用者が UI で作った抑制ルールが**効かない**。
//
// 抑制エンジン自体は前からあり、server-detect の Engine は起動時からそれを見て
// いた。ところが P4-6 (#647) で DB Sigma ルールの所有権が server-api に移り、
// リアルタイムのアラートはほぼ全部この AlertPipeline が作るようになった。
// **抑制を効かせる側と、アラートを作る側が入れ替わった**わけだが、結線は
// 移らなかった。結果として「抑制ルールを作ったのにアラートが止まらない」状態が
// 残る——しかも UI 上はルールが有効に見えるので、壊れていること自体が見えない。
//
// 同じ matcher / 同じローダを使うので、両プロセスは同じルールを見る。
// SetSelfRemediationSuppressor wires the self-inflicted-alert filter. nil は無効。
func (p *AlertPipeline) SetSelfRemediationSuppressor(s *SelfRemediationSuppressor) {
	p.selfRemediation = s
}

func (p *AlertPipeline) SetSuppressionMatcher(m *SuppressionMatcher, hits SuppressionHitCounter) {
	p.suppression = m
	p.suppressionHit = hits
}

// SetRemediationEngine wires a remediation.Engine so that every new alert
// automatically triggers matching remediation rules.
// Call this before Start(); safe to call with nil (disables auto-remediation).
func (p *AlertPipeline) SetRemediationEngine(e *remediation.Engine) {
	p.remediation = e
}

// SetCorrelationEngine wires a correlation.Engine so that every new alert is
// fed into the sliding-window incident correlator.
// Call this before Start(); safe to call with nil (disables correlation).
func (p *AlertPipeline) SetCorrelationEngine(e *correlation.Engine) {
	p.corr = e
}

// isDuplicate returns true if an alert with the same key fired within the window.
// Thread-safe via dedupMu.
func (p *AlertPipeline) isDuplicate(key string, window time.Duration) bool {
	p.dedupMu.Lock()
	defer p.dedupMu.Unlock()
	if last, ok := p.dedupCache[key]; ok && time.Since(last) < window {
		return true
	}
	p.dedupCache[key] = time.Now()
	return false
}

// forgetDuplicate drops key from the dedup cache so the next matching event in
// the same window is evaluated again instead of being folded away.
//
// ★**抑制されたアラートが畳みの窓を使い切ってはいけない。**
//
// isDuplicate は「見た」ことを記録してから false を返すので、鍵を取った
// 1 件目が運用者の抑制ルールに当たると、**その後 5 分間、同じ
// (エージェント, ルール) の一致はすべて畳まれる** —— 抑制条件に当たらない
// 事象まで消える。
//
// 畳みの鍵には問い合わせ名もコマンドラインも入っていない（sigmaDedupKey）。
// つまり「自己ノイズの問い合わせ」と「本物の問い合わせ」は同じ鍵になる。
// 自己ノイズを `dns_query_suffix` で抑制したとき、その直後 5 分間に来た
// 本物の問い合わせが**どのアラートにも結び付かずに消える**ことになる。
//
// そこで、抑制が成立したら鍵を返す。同じ自己ノイズが連続すれば抑制の
// ヒット数はその回数だけ増えるが（畳まれなくなるので）、**数えられる方向の
// 変化である**。逆は測れない。
func (p *AlertPipeline) forgetDuplicate(key string) {
	p.dedupMu.Lock()
	defer p.dedupMu.Unlock()
	delete(p.dedupCache, key)
}

// GetSigmaEvaluator returns the SigmaEvaluator used by this pipeline so that
// callers can load rules before starting the pipeline.
func (p *AlertPipeline) GetSigmaEvaluator() *SigmaEvaluator {
	return p.sigma
}

// ReloadSigmaRules atomically replaces all Sigma rules (builtins + DB) without
// restarting the pipeline. Call this after API writes to detection_rules so the
// live pipeline picks up the change immediately.
func (p *AlertPipeline) ReloadSigmaRules() {
	if err := p.sigma.ReloadFromDB(p.pool); err != nil {
		metrics.BackgroundFailed("alert_pipeline", err, "alert_pipeline: sigma rule reload failed")
		return
	}
	slog.Info("alert_pipeline: sigma rules reloaded", "count", p.sigma.RuleCount())
	// 待機系の RuleEngine（SequenceEngine）も同じ合図で読み直す（stateful_standby.go）。
	p.standby.reloadRules()
}

// GetAnomalyDetector returns the StatAnomalyDetector used by this pipeline.
func (p *AlertPipeline) GetAnomalyDetector() *StatAnomalyDetector {
	return p.anomaly
}

// pipelineSubjects are the event subjects the AlertPipeline consumes. Events are
// published as events.<agentID>.<type> (ingestion/handler.go).
//
// This list is DERIVED, not hand-written. The AlertPipeline is the only evaluator
// that loads the built-in Sigma rule set, so an event type missing from this
// filter makes every built-in rule targeting it structurally dark — the sensor
// emits, ingestion publishes, the DB stores it, and the rule is simply never
// reached. Hand-maintaining the list is what produced exactly that: it listed
// four types while eventTypeCategories (sigma_category.go) declares fourteen,
// so the built-in ps_script, image_load, dns_query, authentication,
// create_remote_thread, process_access, pipe_created, wmi_event and device_event
// rules could not fire in production regardless of their content.
//
// eventTypeCategories is the right source because it is precisely "the event
// types a built-in rule may legitimately match", maintained against the rule
// corpus. Subscribing to a type nothing publishes yet is harmless (the filter
// simply never matches), and it means a new sensor's rules work the day the
// sensor lands instead of failing silently until someone runs a live test.
//
// Types deliberately NOT here are those with no Sigma rules at all
// (process_stats, process_block, memory, resource_usage): they are handled by
// engine.go's typedFindings path, and feeding this pipeline high-rate pure
// telemetry would cost throughput for no detection.
var pipelineSubjects = buildPipelineSubjects()

func buildPipelineSubjects() []string {
	out := make([]string, 0, len(eventTypeCategories))
	for evType := range eventTypeCategories {
		out = append(out, "events.*."+evType)
	}
	// Stable order: FilterSubjects is part of the durable consumer's config, and
	// map iteration order would make CreateOrUpdateConsumer look like a config
	// change on every restart.
	sort.Strings(out)
	return out
}

// Start consumes events and runs them through the detection engines until ctx
// is cancelled. It prefers a DURABLE JetStream consumer on the EVENTS stream so
// a burst (e.g. a discovery flood, or a real attack spawning many processes)
// cannot silently drop events the way a core-NATS subscription does — JetStream
// paces delivery to the consumer and redelivers un-acked messages. If JetStream
// is unavailable it falls back to the original core-NATS subscription.
func (p *AlertPipeline) Start(ctx context.Context) error {
	// **設定を起動時に必ず外へ出す。**
	//
	// カテゴリゲート (P4-9) のスイッチは .env にしか無く、ログにも指標にも
	// 出ていなかった。2026-09-02 に実際に起きたこと: 検証環境で有効化した
	// 3 時間 40 分後、別のデプロイが .env を書き換えて api を再作成し、
	// スイッチが空に戻った。**エラーもログも出ないので、13 時間気付かなかった。**
	// 前後比較のスクリプトは平然と数字を出し、大半が OFF の期間を含む比較を
	// 判定に見える形で提示していた。
	//
	// 運用者が「有効にした」と思っているものが実際に有効かどうかは、
	// 外から確かめられなければならない。ログは人が読む用、gauge は
	// 監視と自動チェック用。
	recordCategoryGateSetting()

	// 畳んだ通知の続報。JetStream / core NATS のどちらで動いても要る。
	safego.Loop("detection.AlertPipeline.runNotifySummaries", func() { p.runNotifySummaries(ctx) })

	js, err := jetstream.New(p.nc)
	if err != nil {
		metrics.BackgroundFailed("alert_pipeline", err, "alert_pipeline: JetStream unavailable — falling back to core NATS (events may drop under burst)")
		p.standby.start(ctx, nil, nil)
		return p.startCoreNATS(ctx)
	}
	stream, err := js.Stream(ctx, "EVENTS")
	if err != nil {
		metrics.BackgroundFailed("alert_pipeline", err, "alert_pipeline: EVENTS stream not found — falling back to core NATS")
		p.standby.start(ctx, nil, nil)
		return p.startCoreNATS(ctx)
	}
	// 状態付き検知器の待機系（stateful_standby.go。台帳 P5-25）。この下の durable
	// （alert-pipeline）とは別の、自前の ordered consumer で全量を届いた順に受け取る
	// —— api が複数台だと durable は端末のイベントを台ごとに分けてしまい、どの台の
	// 検知器も閾値に届かない。server-detect の consumer の見張りもここで始める。
	p.standby.start(ctx, js, stream)
	consumer, err := stream.CreateOrUpdateConsumer(ctx, alertPipelineConsumerConfig())
	if err != nil {
		metrics.BackgroundFailed("alert_pipeline", err, "alert_pipeline: durable consumer create failed — falling back to core NATS")
		return p.startCoreNATS(ctx)
	}

	sem := make(chan struct{}, alertPipelineConcurrency) // bound concurrent event processing
	slog.Info("alert_pipeline: durable consumer を設定しました",
		"durable", AlertPipelineConsumerName,
		"concurrency", alertPipelineConcurrency,
		"max_ack_pending", alertPipelineMaxAckPending,
		"ack_wait", alertPipelineAckWait.String(),
		"max_deliver", alertPipelineMaxDeliver,
	)
	cc, err := consumer.Consume(safego.Callback("detection.AlertPipeline.consume", func(msg jetstream.Msg) {
		sem <- struct{}{}
		safego.Go("detection.AlertPipeline.handleEvent", func() {
			defer func() { <-sem }()
			settleJetStreamMsg(msg, p.handleEvent(ctx, msg.Subject(), msg.Data()))
		})
	}))
	if err != nil {
		metrics.BackgroundFailed("alert_pipeline", err, "alert_pipeline: consume failed — falling back to core NATS")
		return p.startCoreNATS(ctx)
	}
	defer cc.Stop()

	slog.Info("alert_pipeline: started (JetStream durable consumer 'alert-pipeline')", "subjects", pipelineSubjects)
	<-ctx.Done()
	return nil
}

// startCoreNATS is the fallback path: a plain core-NATS subscription (at-most-once;
// may drop under burst). Used only when JetStream is unavailable.
func (p *AlertPipeline) startCoreNATS(ctx context.Context) error {
	subs := make([]*nats.Subscription, 0, len(pipelineSubjects))
	for _, subj := range pipelineSubjects {
		sub, err := p.nc.Subscribe(subj, safego.Callback("detection.AlertPipeline.coreNATS", func(msg *nats.Msg) {
			recordCoreNATSOutcome(p.handleEvent(ctx, msg.Subject, msg.Data))
		}))
		if err != nil {
			for _, s := range subs {
				_ = s.Unsubscribe()
			}
			return fmt.Errorf("alert_pipeline: subscribe %s: %w", subj, err)
		}
		subs = append(subs, sub)
		slog.Info("alert_pipeline: subscribed (core NATS)", "subject", subj)
	}
	defer func() {
		for _, s := range subs {
			_ = s.Unsubscribe()
		}
		slog.Info("alert_pipeline: stopped")
	}()
	<-ctx.Done()
	return nil
}

// ─── Event Handler ───────────────────────────────────────────

// handleEvent processes a single NATS event message.
//
// 返り値で JetStream への返し方が決まる（alert_pipeline_ack.go の settleJetStreamMsg）。
// 1 件のイベントから複数のアラートを作るので、**1 つでも一時失敗なら再配信させる**。
// 再配信で同じイベントをもう一度評価しても、既に作れたアラートは畳みの鍵
// （isDuplicate、5 分）で畳まれ、作れなかったものだけが作り直される —— そのために
// 書き込みに失敗した鍵は戻す（forgetDuplicate）。
//
// 再配信で二重になり得るもの（分かっていて受け入れている）:
//   - 改ざん所見（foldsRepeats が false なので畳まない）。一時失敗と同じイベントで
//     別の一致が作れていた場合だけ
//   - ユーザー定義ルールの閾値カウンタと UEBA の特徴量は、同じイベントを 2 度数える
//     （アラートは畳みの鍵で 1 件に留まる）
func (p *AlertPipeline) handleEvent(ctx context.Context, subject string, data []byte) eventOutcome {
	// edr_nats_messages_processed_total。**subject をそのまま入れない。**
	// 実物は `events.<エージェント>.<種別>` で、真ん中が開いているので
	// 系列が端末の数だけ増える（Prometheus は系列を手放さない）。
	// 末尾の種別だけを、既知の集合に閉じて入れる。
	metrics.NATSMessagesProcessed.WithLabelValues(subjectLabel(subject)).Inc()

	var envelope map[string]interface{}
	if err := json.Unmarshal(data, &envelope); err != nil {
		metrics.BackgroundFailed("alert_pipeline", err, "alert_pipeline: failed to parse event JSON", "subject", subject)
		// 何度送り直しても読めない。再配信させずに打ち切る（Term）。
		return outcomeDrop
	}
	outcome := outcomeOK

	// Flatten NormalizedEvent: copy top-level metadata and merge nested data payload.
	event := flattenNormalizedEvent(envelope)

	// The events.event_id ingestion persisted this event as, recorded on every
	// alert built from it so the alert can be traced back to its evidence.
	// Deliberately NOT merged into `event`: flattenNormalizedEvent copies a fixed
	// allowlist, and "event_id" is already a DETECTION field name (the numeric
	// Windows Event ID, e.g. 5861) — merging the envelope's UUID under that key
	// would silently break every rule selecting on it.
	evidenceID, _ := envelope["event_id"].(string)

	// Resolve the parent image name from ppid so Sigma ParentImage rules can fire.
	// flattenNormalizedEvent already applied the alias layer; re-apply it so the
	// freshly-injected parent_process maps onto ParentImage.
	if p.parents != nil {
		p.parents.waitForAncestry(ctx, event)
		p.parents.enrich(event)
		addPipelineSigmaAliases(event)
	}

	// ── Sigma evaluation ────────────────────────────────────
	for _, match := range p.sigma.EvaluateEventForTenant(event, p.sigmaTenant(ctx, event)) {
		slog.Info("alert_pipeline: sigma match",
			"rule", match.RuleTitle,
			"level", match.Level,
			"subject", subject,
		)
		outcome = outcome.worse(insertOutcome(p.createAlertFromSigma(ctx, match, event, evidenceID)))
	}

	// ── IOC matching via existing IOCMatcher ────────────────
	if p.ioc != nil {
		for _, hit := range p.ioc.CheckEvent(event) {
			slog.Info("alert_pipeline: IOC match",
				"type", hit.IOC.Type,
				"value", hit.Value,
				"field", hit.MatchedOn,
			)
			outcome = outcome.worse(insertOutcome(p.createAlertFromIOC(ctx, hit, event, evidenceID)))
		}
	}

	// ── ユーザー定義ルール ──────────────────────────────────
	if p.custom != nil && p.custom.RuleCount() > 0 {
		// 端末のテナントを引けなかった（DB 障害・停止で ctx が切れた）なら、ルールを
		// 当てずに Ack してはいけない —— それは「一致なし」と区別できないまま
		// アラートを失う（A5 と同じ形）。再配信させて、引けるようになってから当てる。
		// 端末が無い・テナントが無いは誤りではなく ""（どのルールも当てない。B10）。
		tenant, tenantErr := p.customTenant(ctx, event)
		if tenantErr != nil {
			outcome = outcome.worse(insertOutcome(tenantErr))
		}
		// 鍵はメッセージ本文のハッシュ。再配信では同じ本文が届くので、書けなかった
		// 閾値の一致を取り戻せる（CustomRuleEvaluator.ReleaseMatch）。
		sum := sha256.Sum256(data)
		for _, m := range p.custom.EvaluateEventForTenantKeyed(event, tenant, hex.EncodeToString(sum[:16])) {
			slog.Info("alert_pipeline: custom rule match",
				"rule", m.Rule.Name, "count", m.Count, "subject", subject)
			outcome = outcome.worse(insertOutcome(p.createAlertFromCustomRule(ctx, m, event, evidenceID)))
		}
	}

	// ── UEBA anomaly detection ───────────────────────────────
	// ueba_anomalies の書き込みの失敗は再配信の理由にしない。特徴量の状態は
	// 評価のたびに進むので、送り直すと同じイベントを 2 度数える（重複の行は
	// dedup_bucket の一意索引が防ぐが、窓のカウントは防げない）。
	p.checkUEBAAnomaly(ctx, event)

	return outcome
}

// GetCustomRuleEvaluator returns the custom rule evaluator so callers can
// load/reload rules from the DB.
func (p *AlertPipeline) GetCustomRuleEvaluator() *CustomRuleEvaluator { return p.custom }

// ReloadCustomRules re-reads custom_alert_rules from the DB.
func (p *AlertPipeline) ReloadCustomRules(ctx context.Context) error {
	if p.custom == nil {
		return nil
	}
	return p.custom.LoadFromDB(ctx, p.pool)
}

// createAlertFromCustomRule inserts an alert for a custom rule that reached its
// threshold. 書き込みの誤りを返す（畳んだときは nil、抑制したときは errAlertSuppressed）。
func (p *AlertPipeline) createAlertFromCustomRule(ctx context.Context, m CustomRuleMatch, event map[string]interface{}, evidenceID string) error {
	hostname, _ := event["hostname"].(string)
	agentID, _ := event["agent_id"].(string)

	// Sigma / IOC と同じ 5 分の重複抑制。閾値到達のたびに同じアラートが
	// 積み上がるのを防ぐ。
	dedupKey := "custom:" + agentID + ":" + m.Rule.ID
	if p.isDuplicate(dedupKey, 5*time.Minute) {
		return nil
	}

	title := m.Rule.AlertTitle
	if title == "" {
		title = m.Rule.Name
	}
	desc := m.Rule.AlertDescription
	if m.Count > 1 {
		desc = fmt.Sprintf("%s (%d件/%d秒)", desc, m.Count, m.Rule.TimeWindowSeconds)
	}
	var mitre string
	if len(m.Rule.MitreTags) > 0 {
		mitre = m.Rule.MitreTags[0]
	}

	alertID, err := p.insertAlert(ctx, insertAlertParams{
		Source:      AlertSourceCustomRule,
		RuleKey:     store.AlertRuleKeyForCustom(m.Rule.ID),
		AgentID:     agentID,
		Hostname:    hostname,
		RuleName:    m.Rule.Name,
		Severity:    m.Rule.Severity,
		Title:       title,
		Description: desc,
		Status:      "open",
		MITRETech:   mitre,
		EventIDs:    evidenceEventIDs(evidenceID),
		EventTime:   eventTimeFrom(event),
		RawEvent:    event,
		Suppression: SuppressionContextFrom(event),
	})
	if errors.Is(err, errAlertSuppressed) {
		// 抑制されたアラートが畳みの窓を使い切らないように鍵を返す
		// （forgetDuplicate の注記）。失敗ではないので計上もログもしない。
		p.forgetDuplicate(dedupKey)
		return err
	}
	if err != nil {
		// 鍵を戻す。戻さないと、再配信されても・次の一致が来ても、この 5 分間は
		// 「もう作った」として畳まれ、**作れなかったアラートが黙って消える**。
		p.forgetDuplicate(dedupKey)
		// 閾値の一致も保留する。evaluateAt は閾値に達した時点で窓を消すので、
		// 保留しないと再配信されたイベントは 1 件目から数え直しになって閾値に
		// 届かず、「一致なし」で Ack される（ReleaseMatch の注記）。
		if p.custom != nil {
			p.custom.ReleaseMatch(m)
		}
		metrics.BackgroundFailed("alert_pipeline", err, "alert_pipeline: ユーザー定義ルールのアラート登録に失敗しました",
			"rule", m.Rule.Name)
		return err
	}
	p.publishAlertCreated(alertID)
	return nil
}

// ─── Alert Creation ──────────────────────────────────────────

// foldsRepeats reports whether a repeat of the same Sigma rule on the same
// agent should be folded into the first alert of its 5-minute window.
//
// 畳むのは妥当である。同じ誤検知が 1 秒ごとに鳴れば画面が埋まる。
//
// ★ **ただし改ざん所見は畳まない。回数そのものが証拠だからである。**
//
//   - `watchdog_missing` 1 回 → 偶発的なクラッシュかもしれない
//   - **12 秒に 3 回** → 明確に誰かが繰り返し落としている
//
// 畳むとこの 2 つが画面上で区別できない。しかも isDuplicate は捨てた回数を
// 数えず、`alerts` に回数の列も無いので、**2 件目以降は痕跡ごと消える**
// （所見そのものは events_raw に残るが、どのアラートにも結び付かない）。
//
// 2026-09-24 の実機検証で実測した: ウォッチドッグを 6 秒間隔で 3 回落とし、
// エージェントは 3 回とも報告し、3 件とも events_raw に届いていたのに、
// アラートは 1 件だった。原因を送信側に求めて 3 回外したあと、ここに行き着いた
// (#1252)。
//
// 改ざん所見は平常時にほぼ出ないので、畳まなくてもノイズは増えにくい。
// クラッシュループする監督者は 1 回ごとにアラートを出すことになるが、SCM の
// 復旧は最短でも 10 秒おきなので上限があり、**監督者が落ち続けていること
// 自体が知らせるべき事態**である。
//
// 本来の形は「捨てずに既存アラートの回数を増やす」で、それは改ざんに限らず
// 総当たりや横展開の試行にも効く。範囲が大きいので別に進める。
func foldsRepeats(event map[string]interface{}) bool {
	t, _ := event["type"].(string)
	return t != "tamper"
}

// sigmaDedupKey は Sigma の一致を 5 分間畳むための鍵。
//
// **DB のルールは rules.id で分ける。** 段階 2 から、共有のルール（ビルトインを含む）と
// 同じ題名のテナントのルールを両方当てる（設計書 §2.3）。題名だけで畳むと、後に処理した
// 方 —— ビルトインが先に読まれるので、たいていテナントのルール —— のアラートが捨てられ、
// その重大度も rule_id も残らない。共有の DB ルールは読込みで題名が一意になっているので、
// id で分けても今までと同じ畳み方になる。ビルトインは行が無いので題名のまま。
func sigmaDedupKey(agentID string, match SigmaMatch) string {
	if match.RuleID != "" {
		return agentID + ":rule:" + match.RuleID
	}
	return agentID + ":" + match.RuleTitle
}

// createAlertFromSigma inserts an alert for a Sigma rule match.
// 書き込みの誤りを返す（畳んだときは nil、抑制したときは errAlertSuppressed）。
func (p *AlertPipeline) createAlertFromSigma(ctx context.Context, match SigmaMatch, event map[string]interface{}, evidenceID string) error {
	hostname, _ := event["hostname"].(string)
	agentID, _ := event["agent_id"].(string)

	// Deduplicate: suppress repeat alerts for the same rule+agent within 5 minutes.
	//
	// ★ 改ざん所見は畳まない。理由は foldsRepeats のコメント。
	if foldsRepeats(event) {
		if p.isDuplicate(sigmaDedupKey(agentID, match), 5*time.Minute) {
			return nil
		}
	}

	// A rule loaded from the `rules` table reports the severity that table
	// declares; only builtins (Severity 0) fall back to deriving one from the
	// Sigma level.
	//
	// This is not cosmetic. server-detect emits the same finding using the same
	// column, and dedup.DedupKey is (title, severity, source, agent) — so while
	// the API said 3 ("low" -> 3) and the engine said 4, the two copies of one
	// detection could never be recognised as duplicates. Title case already did
	// not matter (DedupKey lowercases it); severity was the whole difference.
	// It matters because the engines' copies arrive 7-8 minutes apart on average
	// (measured), far outside the cross-engine pass's 6-minute window — so the
	// 1-hour title pass is the only one that can reach them, and a severity
	// mismatch is enough to keep it from trying.
	severity := match.Severity
	if severity == 0 {
		severity = sigmaLevelToInt(match.Level)
	}

	alertID, err := p.insertAlert(ctx, insertAlertParams{
		Source:      AlertSourceSigma,
		AgentID:     agentID,
		Hostname:    hostname,
		RuleName:    match.RuleTitle,
		Severity:    severity,
		RuleID:      match.RuleID,
		RuleKey:     sigmaRuleKey(match),
		Title:       "[Sigma] " + match.RuleTitle,
		Description: fmt.Sprintf("Sigma rule '%s' matched (level: %s)", match.RuleTitle, match.Level),
		Status:      "open",
		MITRETech:   parseMITRETechFromTags(match.Tags),
		EventIDs:    evidenceEventIDs(evidenceID),
		EventTime:   eventTimeFrom(event),
		RawEvent:    event,
		Suppression: SuppressionContextFrom(event),
	})
	if errors.Is(err, errAlertSuppressed) {
		// 抑制されたアラートが畳みの窓を使い切らないように鍵を返す
		// （forgetDuplicate の注記）。鍵を取ったときだけ返す ——
		// 畳まない事象（改ざん所見）はここで鍵を持っていない。
		// 失敗ではないので計上もログもしない。
		if foldsRepeats(event) {
			p.forgetDuplicate(sigmaDedupKey(agentID, match))
		}
		return err
	}
	if err != nil {
		// 鍵を戻す（抑制と同じ理由。2026-12-18 見直し A5）。戻さないと、INSERT が
		// 落ちた 1 件目が鍵を握ったまま、再配信も後続の一致も 5 分間すべて畳まれ、
		// **アラートが 1 件も残らない**。
		if foldsRepeats(event) {
			p.forgetDuplicate(sigmaDedupKey(agentID, match))
		}
		slog.Warn("alert_pipeline: failed to insert sigma alert", "rule", match.RuleTitle, "error", err)
		metrics.AlertInsertFailures.WithLabelValues("sigma").Inc()
		return err
	}

	p.publishAlertCreated(alertID)
	wsbus.Global().Broadcast("new_alert", map[string]interface{}{
		"id":       alertID,
		"severity": match.Level,
		"title":    "[Sigma] " + match.RuleTitle,
		"agent_id": agentID,
	})

	if p.remediation != nil {
		// 元のイベントから対象（パス・pid）を引いて渡す（台帳 P5-48）。
		target := remediation.TargetFromEvent(event)
		safego.Go("detection.AlertPipeline.triggerRemediation", func() {
			p.remediation.TriggerOnAlertWithTarget(detachedSystemContext(), alertID, agentID, hostname, severity, match.Tags, target)
		})
	}

	if p.corr != nil {
		eventType, _ := event["type"].(string)
		// Enrich a per-call copy of the event with the matched technique and
		// attack-surface marker so correlation rules can key on them. A copy
		// (not the shared event map) avoids a data race with concurrent Sigma
		// matches mutating the same event and overwriting the marker.
		tech := parseMITRETechFromTags(match.Tags)
		corrData := make(map[string]interface{}, len(event)+2)
		for k, v := range event {
			corrData[k] = v
		}
		corrData["_matched_technique"] = tech
		switch {
		case isCloudTechnique(tech):
			corrData["_attack_surface"] = "cloud"
		case isADTechnique(tech):
			corrData["_attack_surface"] = "ad"
		}
		if isRansomwarePrecursor(tech) {
			corrData["_ransomware_precursor"] = "true"
		}
		if isExfilTechnique(tech) {
			corrData["_exfil_activity"] = "true"
		}
		if isContainerEscalation(tech) {
			corrData["_container_escalation"] = "true"
		}
		if isCredentialTheft(tech) {
			corrData["_credential_theft"] = "true"
		}
		if isDiscoveryRecon(tech) {
			corrData["_discovery_recon"] = "true"
		}
		safego.Go("detection.AlertPipeline.createAlertFromSigma", func() {
			if inc := p.corr.ProcessAlert(detachedSystemContext(), alertID, agentID, eventType, tech, severity, corrData); inc != nil {
				p.publishIncidentCreated(inc.ID, inc.Title, inc.Severity)
			}
		})
	}
	return nil
}

// cloudAttackTechniques is the set of ATT&CK techniques whose builtin Sigma rules
// indicate hands-on-keyboard cloud attacker activity (cloud CLI discovery,
// persistence, privilege escalation, defense evasion, and cloud credential
// theft). An alert on any of these marks the event's attack surface as "cloud"
// so the multi-stage cloud correlation rule (corr-006) can chain them.
var cloudAttackTechniques = map[string]bool{
	"T1526":     true, // Cloud Service / IAM Discovery
	"T1580":     true, // Cloud Infrastructure Discovery
	"T1619":     true, // Cloud Storage Object Discovery
	"T1136.003": true, // Cloud Account Creation
	"T1098.001": true, // Additional Cloud Credentials
	"T1098.003": true, // Additional Cloud Roles
	"T1562.008": true, // Disable/Modify Cloud Logs
	"T1562.007": true, // Disable/Modify Cloud Firewall
	"T1578":     true, // Modify Cloud Compute Infrastructure
	"T1552.005": true, // Cloud Instance Metadata API
	"T1552.007": true, // Container/K8s API credentials
	"T1078.004": true, // Valid Accounts: Cloud
}

// isCloudTechnique reports whether a primary ATT&CK technique (as produced by
// parseMITRETechFromTags) belongs to the cloud attack surface.
func isCloudTechnique(tech string) bool {
	return cloudAttackTechniques[strings.ToUpper(tech)]
}

// adAttackTechniques is the set of ATT&CK techniques whose builtin Sigma rules
// indicate hands-on-keyboard Active Directory attacker activity — domain
// reconnaissance, Kerberos credential theft/forging, and credential-material
// lateral movement — i.e. the classic on-prem path to Domain Admin. An alert on
// any of these marks the event's attack surface as "ad" so the multi-stage AD
// correlation rule (corr-007) can chain them.
var adAttackTechniques = map[string]bool{
	// Domain reconnaissance
	"T1482":     true, // Domain Trust Discovery
	"T1087.002": true, // Domain Account Discovery (+ BloodHound/SharpHound)
	"T1018":     true, // Remote System / DC Discovery
	"T1069.002": true, // Domain Group Discovery
	"T1135":     true, // Network Share Discovery
	"T1615":     true, // Group Policy Discovery
	// Kerberos credential access / forging
	"T1558.003": true, // Kerberoasting
	"T1558.004": true, // AS-REP Roasting
	"T1558.001": true, // Golden/Silver Ticket
	// Credential-material lateral movement / replication
	"T1550.002": true, // Pass-the-Hash
	"T1550.003": true, // Pass-the-Ticket
	"T1003.006": true, // DCSync
	"T1207":     true, // DCShadow (rogue DC)
	// Modern AD → Domain Admin: AD CS abuse, coercion, and NTLM relay (the
	// ESC8 coercion → relay → certificate → DA path).
	"T1649":     true, // AD CS Certificate Abuse (Certipy / ESC1-16)
	"T1187":     true, // Authentication Coercion (PetitPotam/Coercer/DFSCoerce)
	"T1557.001": true, // LLMNR/NBT-NS Poisoning & NTLM Relay (Responder/ntlmrelayx)
}

// isADTechnique reports whether a primary ATT&CK technique belongs to the
// on-prem Active Directory attack surface.
func isADTechnique(tech string) bool {
	return adAttackTechniques[strings.ToUpper(tech)]
}

// ransomwarePrecursorTechniques is the set of ATT&CK techniques whose builtin
// Sigma rules fire on the destructive "prep" steps ransomware runs just BEFORE
// mass encryption — inhibiting recovery, stopping services, disabling defenses,
// wiping, and clearing logs. Any two of these in a short window is a strong
// pre-encryption ransomware signal that corr-008 escalates.
var ransomwarePrecursorTechniques = map[string]bool{
	"T1490":     true, // Inhibit System Recovery (vssadmin/wbadmin/bcdedit)
	"T1489":     true, // Service Stop
	"T1562.001": true, // Impair Defenses: Disable Security Tools
	"T1562.004": true, // Impair Defenses: Disable/Modify System Firewall
	"T1485":     true, // Data Destruction
	"T1561":     true, // Disk Wipe
	"T1070.001": true, // Indicator Removal: Clear Windows Event Logs
}

// isRansomwarePrecursor reports whether a primary ATT&CK technique is a
// destructive ransomware pre-encryption step.
func isRansomwarePrecursor(tech string) bool {
	return ransomwarePrecursorTechniques[strings.ToUpper(tech)]
}

// exfilTechniques is the set of ATT&CK techniques whose builtin Sigma rules
// indicate data collection/staging and exfiltration over a channel. Seeing
// collection followed by an exfil channel (or two exfil channels) in a short
// window is data theft in progress, which corr-009 escalates.
var exfilTechniques = map[string]bool{
	"T1560.001": true, // Archive Collected Data via Utility
	"T1071.002": true, // Exfil over FTP/TFTP
	"T1071.003": true, // Exfil over mail protocols
	"T1071.004": true, // DNS tunneling / exfil
	"T1048":     true, // Exfil over alternative protocol
	"T1567.002": true, // Exfil to cloud storage
}

// isExfilTechnique reports whether a primary ATT&CK technique is data
// collection/staging or exfiltration over a channel.
func isExfilTechnique(tech string) bool {
	return exfilTechniques[strings.ToUpper(tech)]
}

// containerEscalationTechniques is the set of ATT&CK techniques whose builtin
// Sigma rules fire on steps of a container-to-host or container-to-cluster
// breakout — deploying a privileged container, escaping to the host namespace,
// running commands inside containers, and stealing the in-pod Kubernetes
// service-account token. Any two of these in a short window is an active
// container breakout that corr-010 escalates.
var containerEscalationTechniques = map[string]bool{
	"T1610":     true, // Deploy Container (privileged / host namespace)
	"T1611":     true, // Escape to Host
	"T1609":     true, // Container Administration Command (exec)
	"T1552.007": true, // Container/K8s API credentials (service-account token)
	"T1613":     true, // Container and Resource Discovery
}

// isContainerEscalation reports whether a primary ATT&CK technique is a step in
// a container-to-host / container-to-cluster breakout.
func isContainerEscalation(tech string) bool {
	return containerEscalationTechniques[strings.ToUpper(tech)]
}

// credentialTheftTechniques is the set of ATT&CK techniques whose builtin Sigma
// rules fire on credential harvesting from a specific source — OS credential
// stores (LSASS/SAM/LSA/NTDS/DCC2/DCSync), password/credential stores
// (browsers, Credential Manager, keychain), and unsecured credentials (files,
// registry, GPP, shell history, cloud metadata). Two or more of these in a short
// window is multi-source credential theft by a hands-on operator that corr-011
// escalates — distinct from corr-002 (one technique fanning across ≥3 agents).
var credentialTheftTechniques = map[string]bool{
	// OS Credential Dumping (T1003.*)
	"T1003.001": true, // LSASS memory
	"T1003.002": true, // Security Account Manager (SAM)
	"T1003.003": true, // NTDS.dit
	"T1003.004": true, // LSA secrets
	"T1003.005": true, // Cached domain credentials (DCC2)
	"T1003.006": true, // DCSync
	"T1003.007": true, // Proc filesystem memory
	"T1003.008": true, // /etc/passwd and /etc/shadow
	// Credentials from Password Stores (T1555.*)
	"T1555.001": true, // Keychain
	"T1555.003": true, // Credentials from web browsers
	"T1555.004": true, // Windows Credential Manager
	"T1555.005": true, // Password managers
	// Unsecured Credentials (T1552.*)
	"T1552.001": true, // Credentials in files
	"T1552.002": true, // Credentials in registry
	"T1552.003": true, // Bash / shell history
	"T1552.004": true, // Private keys
	"T1552.005": true, // Cloud instance metadata
	"T1552.006": true, // Group Policy Preferences
	// Steal or Forge Kerberos Tickets (T1558.*)
	"T1558.001": true, // Golden/Silver ticket
	"T1558.003": true, // Kerberoasting
	"T1558.004": true, // AS-REP roasting
}

// isCredentialTheft reports whether a primary ATT&CK technique is credential
// harvesting from an OS store, password store, or unsecured location.
func isCredentialTheft(tech string) bool {
	return credentialTheftTechniques[strings.ToUpper(tech)]
}

// discoveryReconTechniques is the set of ATT&CK Discovery techniques whose
// builtin Sigma rules fire on a single enumeration command (accounts, system,
// network, domain/AD, shares, services, security software). A burst of three or
// more of these in a short window is an operator mapping the environment before
// escalation/lateral movement, which corr-012 escalates. This mirrors the
// detection-server SequenceEngine's discovery-burst rule (migration 307) in the
// api-server correlation engine.
var discoveryReconTechniques = map[string]bool{
	"T1087":     true, // Account Discovery
	"T1087.001": true, // Local Account
	"T1087.002": true, // Domain Account
	"T1082":     true, // System Information Discovery
	"T1016":     true, // System Network Configuration
	"T1018":     true, // Remote System Discovery
	"T1046":     true, // Network Service Scanning
	"T1057":     true, // Process Discovery
	"T1069":     true, // Permission Groups Discovery
	"T1069.001": true, // Local Groups
	"T1069.002": true, // Domain Groups
	"T1049":     true, // System Network Connections
	"T1033":     true, // System Owner/User Discovery
	"T1007":     true, // System Service Discovery
	"T1012":     true, // Query Registry
	"T1518":     true, // Software Discovery
	"T1518.001": true, // Security Software Discovery
	"T1615":     true, // Group Policy Discovery
	"T1482":     true, // Domain Trust Discovery
	"T1135":     true, // Network Share Discovery
	"T1201":     true, // Password Policy Discovery
	"T1613":     true, // Container and Resource Discovery
}

// isDiscoveryRecon reports whether a primary ATT&CK technique is a Discovery /
// environment-enumeration command.
func isDiscoveryRecon(tech string) bool {
	return discoveryReconTechniques[strings.ToUpper(tech)]
}

// createAlertFromIOC inserts an alert for an IOC match.
//
// title は store.IOCAlertTitlePrefixEN から組み立てる。IOC とアラートを結ぶ
// 手掛かりは title しかなく (alerts に ioc_id は無く、rule_id は uuid なので
// この経路では NULL のまま)、store 側の IOCStats / TopHits は同じ定数で
// 突き合わせている。プレフィックスを直接書くとエラーにはならず IOC 統計が
// 黙って 0 になるので、定数を経由すること。
func (p *AlertPipeline) createAlertFromIOC(ctx context.Context, hit IOCMatch, event map[string]interface{}, evidenceID string) error {
	hostname, _ := event["hostname"].(string)
	agentID, _ := event["agent_id"].(string)

	ruleName := fmt.Sprintf("IOC Match: %s", hit.IOC.Type)
	iocTitle := store.IOCAlertTitlePrefixEN + hit.Value
	alertID, err := p.insertAlert(ctx, insertAlertParams{
		Source:      AlertSourceIOC,
		RuleKey:     detectorKey("ioc_match"),
		AgentID:     agentID,
		Hostname:    hostname,
		RuleName:    ruleName,
		Severity:    hit.IOC.Severity,
		Title:       iocTitle,
		Description: fmt.Sprintf("Field '%s' matched %s IOC: %s", hit.MatchedOn, hit.IOC.Type, hit.IOC.Description),
		Status:      "open",
		EventIDs:    evidenceEventIDs(evidenceID),
		EventTime:   eventTimeFrom(event),
		RawEvent:    event,
		Suppression: SuppressionContextFrom(event),
	})
	if errors.Is(err, errAlertSuppressed) {
		return err // 運用者の抑制ルールに当たった。失敗ではないので計上もログもしない
	}
	if err != nil {
		slog.Warn("alert_pipeline: failed to insert IOC alert", "type", hit.IOC.Type, "error", err)
		metrics.AlertInsertFailures.WithLabelValues("ioc").Inc()
		return err
	}

	p.publishAlertCreated(alertID)
	wsbus.Global().Broadcast("new_alert", map[string]interface{}{
		"id":       alertID,
		"severity": severityIntToLabel(hit.IOC.Severity),
		"title":    iocTitle,
		"agent_id": agentID,
	})

	if p.remediation != nil {
		iocTags := []string{"ioc", hit.IOC.Type}
		// ★この経路は api では動かない（p.ioc を配線していない。IOC の警報は
		// server-detect の Engine が作り、修復を呼ばない —— 台帳 P5-48）。
		target := remediation.TargetFromEvent(event)
		safego.Go("detection.AlertPipeline.triggerRemediation", func() {
			p.remediation.TriggerOnAlertWithTarget(detachedSystemContext(), alertID, agentID, hostname, hit.IOC.Severity, iocTags, target)
		})
	}

	if p.corr != nil {
		eventType, _ := event["type"].(string)
		safego.Go("detection.AlertPipeline.createAlertFromIOC", func() {
			// IOC hits carry no MITRE tag; the base event category still yields
			// the relevant network/dns sub-types for C2 correlation.
			if inc := p.corr.ProcessAlert(detachedSystemContext(), alertID, agentID, eventType, "", hit.IOC.Severity, event); inc != nil {
				p.publishIncidentCreated(inc.ID, inc.Title, inc.Severity)
			}
		})
	}
	return nil
}

// ─── UEBA Anomaly Detection ──────────────────────────────────

// checkUEBAAnomaly runs behavioural anomaly detection for user-activity events.
//
// ─── サンプルの単位 ──────────────────────────────────────────
//
// **イベント1件がサンプル1件ではない。** 時刻は (利用者, 時間帯, 日) で1件、
// カウントは1分窓あたり1件に畳んでから判定に渡す。畳まずに流していた結果が
// 検証環境の ueba_anomalies 590,523 行 (うち critical 90,953) で、
// 内訳が exec_hour と login_hour だけという状態だった。詳細は
// ueba_features.go の冒頭コメント。
//
// ─── どのイベント種別に利用者名があるか ───────────────────────
//
// ★**2026-11-17 に測り直した。この表は 2 度変わっている。** 上流が載せるように
// なったのに、ここと負債台帳 P4-14 が「持たない」と言い続けていた
// （[[feedback_ledgers_must_follow_the_change]]）。
//
//	実測 (2026-11-17、検証 EC2、24 時間、OS 別):
//
//	           linux                      windows
//	process    227,800 / 100.0%           5,007 / 37.4%
//	file       157,952 / 100.0%          65,102 / 41.4%  ← create のみ（P4-14 の制約）
//	network     39,878 / 100.0%          10,192 / 97.8%
//	dns         18,201 /  99.5%           5,198 / 74.8%
//	auth           457 / 100.0%               -
//	image_load  10,532 /   0.0%         179,346 /  0.0%  ← 今も無い
//	registry         -                    1,221 /  0.0%  ← 今も無い
//
// Linux の DNS は #1856（2026-11-11、eBPF の `udp_sendmsg` で送り主を付ける）で
// 埋まった。P4-14 はそれを「**原理的に不可**」と書いたままだった。
//
// したがって file_op_count / dns_query_count は**実際に発火している**
// （30 日で file_op 1,812 件・dns_query 1,891 件の critical。P4-30 の実測）。
// 以前ここは「事実上 wmi_activity 以外では発火しない」と書いていたが、それは
// もう成り立たない。
//
// 残っていた `image_load` と `registry`（どちらの OS も 0%）は、proto・agent・
// ingestion の 3 層すべてに欄が無かった（2026-12-08 に確かめた。「届いて捨て」
// ではない）。1.4.57 の次の agent から載る（P4-14）。**registry は ETW の経路
// （EDR_AGENT_ETW=1）だけ**で、既定の RegNotifyChangeKeyValue は書き手を報告
// しないので空のまま。どちらも uebaEventMetrics に分岐は無く、UEBA の特徴量は
// 増えない —— 載ることで効くのは、利用者単位の画面と Sigma の `User` である。
// macOS は艦隊に端末が無いので**測っていない**（「不可」とも「可」とも言えない）。
func (p *AlertPipeline) checkUEBAAnomaly(ctx context.Context, event map[string]interface{}) {
	userKey, _ := event["username"].(string)
	if userKey == "" {
		userKey, _ = event["user"].(string)
	}
	if userKey == "" {
		return
	}

	now := time.Now()
	f := p.uebaFeatures()
	hours, counts := uebaEventMetrics(event)

	// 時刻は周期量なので z-score は使わない。24ビンの円環ヒストグラムに
	// 対する希少性で判定する (hourProfile)。
	for _, m := range hours {
		p.judgeHour(ctx, f, userKey, m, now, event)
	}

	// カウントは1分窓で数え、窓が閉じたときの件数を z-score にかける。
	for _, m := range counts {
		if n, closed := f.observeCount(userKey, m, now); closed {
			p.judgeCount(ctx, userKey, m, n, event)
		}
	}

	// 転送量。窓を挟まず値そのものを見る唯一の特徴量で、元から分散を持つ。
	// これも種別で絞る —— bytes_sent / bytes_recv を持つのは network だけだが、
	// 将来ほかの種別が同名の欄を持ったときに黙って混ざるのを防ぐ。
	eventType, _ := event["type"].(string)
	if b, ok := networkBytes(event); ok && eventType == "network" {
		p.anomaly.UpdateBaseline(userKey, "network_bytes", b)
		if r := p.anomaly.CheckAnomaly(userKey, "network_bytes", b); r.IsAnomaly {
			p.saveUEBAAnomaly(ctx, userKey, "network_bytes", r, event)
		}
	}
}

// uebaEventMetrics は1件のイベントから、どの特徴量を取り出すかを決める。
//
// ★ **イベント種別で分ける。フィールドの有無だけで決めてはいけない。**
//
// `process_name` は process 専用の欄ではない —— file / network / dns /
// image_load / registry がいずれも持つ。フィールドの有無だけで判定すると、
// 「そのプロセスが何回実行されたか」ではなく「その名前に言及したイベントが
// 何件あったか」を数えることになる。同じ間違いは anomaly.go で既に起きており
// (DLL ロードがプロセス実行として数えられ、kernel32.dll のアラートが出た)、
// anomaly_event_scope_test.go がその再発を止めている。
//
// UEBA 側は長らくこの罠を踏まずに済んでいたが、それは file / network / dns が
// 利用者名を持たず**入口で捨てられていたから**にすぎない。エージェントが
// username を載せるようになった時点で、種別で分けないと同じ穴に落ちる。
//
// `type` は flattenNormalizedEvent が envelope から写す promoted event type で、
// ingestion の promoteEventType が決める値 (process / file / network / dns /
// auth / service_installed / wmi_activity ...)。
//
// checkUEBAAnomaly から切り出してあるのは、**DB もパイプラインも無しで
// 「このイベントはどの指標に載るか」を表明できるようにするため**。
// ここの取りこぼしは実行時に例外もログも出さず、単にその指標が 0 件になる
// だけなので、純粋関数として固定しておかないと壊れたことに気付けない。
func uebaEventMetrics(event map[string]interface{}) (hours []string, counts []string) {
	eventType, _ := event["type"].(string)
	authAction, _ := event["action"].(string)

	switch eventType {
	case "process":
		// 実行時刻と実行回数。
		if _, ok := event["process_name"]; ok {
			hours = append(hours, "exec_hour")
			counts = append(counts, "process_exec_count")
		}
	case "service_installed":
		// サービス登録は実行に準じるものとして回数だけ数える。時刻は数えない
		// —— 頻度が桁違いに低く、24ビンの希少性判定には母数が足りない。
		//
		// 元は "imagePath" を見ていたが、ingestion が出すのは image_path で、
		// エイリアス層は imagePath→Image の片方向なのでこの分岐は一度も
		// 成立していなかった。
		if _, ok := event["image_path"]; ok {
			counts = append(counts, "process_exec_count")
		}
	case "auth":
		// ログオン時刻。**`logon_type` だけを条件にしてはいけない。**
		//
		// これは Windows Security 4624/4625 の LogonType であり、ingestion は
		// 値が空でないときにしか出さない。検証環境の実測では auth イベント
		// 2,553 件のうち 1,430 件にしか無く、Linux の SSH ログオンや macOS の
		// ログオンは**1件も login_hour に載らなかった**。「ログオン時刻の異常」
		// を名乗る指標が Windows 専用だったことになる。AuthEvent.action は
		// 全プラットフォーム共通で "login" になるので、そちらでも拾う。
		if _, ok := event["logon_type"]; ok || authAction == "login" {
			hours = append(hours, "login_hour")
		}
		// 認証失敗の回数 (brute-force / spraying の代理指標)。
		if authAction == "failed" || authAction == "failure" {
			counts = append(counts, "auth_fail_count")
		}
	case "file":
		// ファイル操作の回数 (mass-encrypt / collect の代理指標)。
		// 元は "file_path" を見ていたが、全イベントで 0 件のキーだった。
		// FileEvent が出すのは path。
		if _, ok := event["path"]; ok {
			counts = append(counts, "file_op_count")
		}
	case "dns":
		// DNS 問い合わせ回数 (beaconing / tunneling の代理指標)。
		//
		// wmi_activity も `query` と `user` を持つが、あちらの query は WQL で
		// 名前解決ではない。種別で分ける前は同じ指標に混ざっていた。
		if _, ok := event["query"]; ok {
			counts = append(counts, "dns_query_count")
		}
	}
	return hours, counts
}

// networkBytes は送受信バイト数の合計を返す。どちらの欄も無ければ false。
//
// ループではなく2つ並べて書いてあるのは、uebaSampledFields の突き合わせテスト
// (ueba_sampled_fields_test.go) が event["..."] の形を読むため。
// 参照するフィールド名がソース上で一様に見えることが、あの検査の前提になっている。
func networkBytes(event map[string]interface{}) (float64, bool) {
	var total float64
	var found bool
	if v, ok := event["bytes_sent"]; ok {
		if fv, ok := toFloat64(v); ok {
			total += fv
			found = true
		}
	}
	if v, ok := event["bytes_recv"]; ok {
		if fv, ok := toFloat64(v); ok {
			total += fv
			found = true
		}
	}
	return total, found
}

// judgeHour は時刻特徴量を1件取り込み、異常なら保存する。
func (p *AlertPipeline) judgeHour(
	ctx context.Context,
	f *uebaFeatures,
	userKey, metric string,
	now time.Time,
	event map[string]interface{},
) {
	v := f.observeHour(userKey, metric, now)
	if !v.Judged || !v.IsAnomaly {
		return
	}
	label := "実行"
	if metric == "login_hour" {
		label = "ログオン"
	}
	res := AnomalyResult{
		MetricName: metric,
		// 「普段この時間帯 (±1時間) に活動している日の割合(%)」。
		Baseline: v.Share * 100,
		Actual:   float64(now.Hour()),
		// ZScore 欄だが、時刻特徴量では 0–10 の有界な希少度。
		// 有界でないと insider-threat のリスクスコア (SUM) が即座に飽和する。
		ZScore:   v.Score,
		Severity: v.Severity,
		Description: fmt.Sprintf(
			"%s の %02d 時台の%s: 過去 %d 日のうちこの時間帯に活動したのは %.1f%% の日のみ",
			userKey, now.Hour(), label, v.ObservedDays, v.Share*100),
		IsAnomaly: true,
	}
	slog.Info("alert_pipeline: UEBA 時刻異常",
		"user", userKey, "metric", metric, "hour", now.Hour(),
		"share", v.Share, "observed_days", v.ObservedDays, "severity", v.Severity)
	p.saveUEBAAnomaly(ctx, userKey, metric, res, event)
}

// judgeCount は閉じた1分窓の件数を z-score にかけ、異常なら保存する。
func (p *AlertPipeline) judgeCount(
	ctx context.Context,
	userKey, metric string,
	n float64,
	event map[string]interface{},
) {
	p.anomaly.UpdateBaseline(userKey, metric, n)
	r := p.anomaly.CheckAnomaly(userKey, metric, n)
	if !r.IsAnomaly {
		return
	}
	slog.Info("alert_pipeline: UEBA anomaly detected",
		"user", userKey, "metric", metric, "z_score", r.ZScore, "severity", r.Severity)
	p.saveUEBAAnomaly(ctx, userKey, metric, r, event)
}

// saveUEBAAnomaly persists an anomaly record to ueba_anomalies.
//
// The table carries two generations of column names: migration 121 created it
// with username/anomaly_type/score, and migration 205 bolted on
// user_key/agent_id/metric_name/z_score/detected_at because the Go code had
// diverged. This INSERT has to fill both sets — the 121 columns are NOT NULL
// with no default, and the readers are split across them too
// (insider_threat_handler.go groups by username, ueba_advanced_handler.go reads
// the newer names).
//
// It previously wrote only the 205 columns, so every insert failed on
// `null value in column "username" violates not-null constraint` and UEBA
// anomalies were never persisted at all. The failure was invisible: it logged at
// Debug level with the guess "table may not exist", which is not what the error
// said. Same silent-failure shape as the detectionmetrics rule_name bug — the
// code ran, the caller was healthy, and the output was quietly empty. The FP
// soak surfaced it by flooding a CI postgres log with ~700 of these.
func (p *AlertPipeline) saveUEBAAnomaly(
	ctx context.Context,
	userKey, metric string,
	result AnomalyResult,
	event map[string]interface{},
) {
	details, _ := json.Marshal(map[string]interface{}{
		"metric":   metric,
		"baseline": result.Baseline,
		"actual":   result.Actual,
		"z_score":  result.ZScore,
		"severity": result.Severity,
	})

	agentID, _ := event["agent_id"].(string)
	description := result.Description
	if description == "" {
		description = fmt.Sprintf("%s が基準値 %.2f に対し %.2f (z=%.2f)",
			metric, result.Baseline, result.Actual, result.ZScore)
	}

	// dedup_bucket は (利用者, メトリクス, 時) の一意キー。
	//
	// 元の INSERT にも ON CONFLICT DO NOTHING は付いていたが、
	// ueba_anomalies の一意制約は PK (gen_random_uuid) だけなので衝突は原理的に
	// 起きず、**重複排除しているように読めて何もしていなかった**。
	// migration 462 が張る部分一意インデックスと組で、ここで初めて効く。
	dedupBucket := time.Now().UTC().Truncate(time.Hour)

	// The casts are load-bearing. Reusing one placeholder across both column
	// generations makes Postgres deduce a single type for it, and the pairs
	// disagree: username is VARCHAR(255) while user_key is TEXT, anomaly_type is
	// VARCHAR(100) while metric_name is TEXT, score is NUMERIC(6,2) while z_score
	// is NUMERIC(8,4). Without the casts the statement is rejected outright with
	// "inconsistent types deduced for parameter $1 (character varying versus
	// text)" — which is how this INSERT would keep failing, just for a new reason.
	_, err := p.pool.Exec(ctx, `
		INSERT INTO ueba_anomalies (
			username, anomaly_type, score, baseline_value, actual_value, description,
			user_key, agent_id, metric_name, z_score, severity, details, detected_at,
			dedup_bucket
		) VALUES (
			$1::text, $2::text, $3::numeric, $4, $5, $6,
			$1::text, $7::uuid, $2::text, $3::numeric, $8, $9::jsonb, NOW(),
			$10
		)
		ON CONFLICT (user_key, metric_name, dedup_bucket) DO NOTHING
	`, userKey, metric, result.ZScore, result.Baseline, result.Actual, description,
		nilStr(agentID), result.Severity, string(details), dedupBucket)
	if err != nil {
		// Warn, not Debug: a persistent failure here empties the whole
		// insider-threat view and nothing else reports it.
		slog.Warn("alert_pipeline: ueba_anomalies への書き込みに失敗しました",
			"error", err, "user", userKey, "metric", metric,
		)
	}
}

// ─── DB Helpers ──────────────────────────────────────────────

type insertAlertParams struct {
	AgentID     string
	Hostname    string
	RuleName    string
	Severity    int
	Title       string
	Description string
	Status      string
	MITRETech   string
	// MITRETags は所見が当てる ATT&CK 技法の全集合（alerts.ai_mitre_tags）。
	// MITRETech は先頭の 1 つだけなので、複数の技法を持つ所見（探索バースト・
	// ブルートフォース成功の T1110+T1078）は、これが無いと残りが ATT&CK の被覆や
	// 技法の絞り込みから消える。nil なら列は NULL（Sigma など単一技法の経路）。
	MITRETags []string
	EventIDs  []string
	// EventTime はイベントが端末で実際に起きた時刻。nil なら列は NULL に
	// なり、読み手は created_at (行の書き込み時刻) に落とす。
	// nil は「遅れが無い」ではなく「発生時刻を知らない」の意。
	EventTime *time.Time
	// Source は「どの検知経路が鳴らしたか」（alerts.source）。空なら列の既定
	// 'custom' になる。以前は誰も渡しておらず、api 経路のアラートは全部
	// 'custom' として保存されていた。
	Source string
	// RuleID は `rules.id`（DB 由来のルールのみ。組み込みには行が無いので空）。
	//
	// **空のまま保存すると alerts.rule_id が NULL になり、alerts↔rules を
	// 結合する検査が「そのルールは一度も発火していない」と読む。** 実測
	// (2026-09-15, 検証EC2): 7 日で 631 回発火した curate 有効ルールが
	// InertRules では「7 日間発火 0」に数えられ、MonitorFP は一度も
	// 自動隔離できていなかった。
	RuleID string
	// RuleKey は alerts.rule_key（store.AlertRuleKey*、台帳 P4-28）。RuleID が
	// あれば空でよい（rule:<RuleID> を導く）。builtin Sigma・IOC・ユーザー定義
	// ルールのように rules 表の行を持たない経路は必ず埋める。
	RuleKey string
	// RawEvent は鳴らしたイベント（alerts.raw_event）。
	//
	// **以前この経路は raw_event を書いていなかった。** 実測 (2026-11-04, 検証EC2):
	// 24 時間の [Sigma] アラート 554 件がすべて raw_event NULL で、どのプロセスが
	// 鳴らしたのかをアラートから辿れなかった（server-detect の経路は書いている）。
	// #647 以降、リアルタイムの Sigma アラートはほぼ全部この経路が作る。
	RawEvent map[string]interface{}
	// Suppression matching inputs. Not persisted — see SuppressionContext.
	Suppression SuppressionContext
}

// errAlertSuppressed is returned by insertAlert when an operator suppression rule
// matched. It is not a failure: callers must stop quietly, not log an error.
var errAlertSuppressed = errors.New("alert suppressed by an operator rule")

// insertAlert writes to the alerts table and returns the new alert ID.
//
// 抑制の判定はここで行う。**この関数がアラート生成の唯一の絞り**で、Sigma /
// IOC / ユーザー定義ルールの 3 経路がすべてここを通る。呼び出し側それぞれに
// 判定を置くと、経路が増えたときに抜ける。
func (p *AlertPipeline) insertAlert(ctx context.Context, params insertAlertParams) (string, error) {
	// 抑制判定にかける候補は、**保存される行と同じ内容**にしておく。
	// ここが実際の INSERT と食い違うと、抑制ルールが見ている対象と保存される
	// 対象が別物になる。
	candidate := &StoredAlert{
		RuleKey:   store.ResolveAlertRuleKey(params.RuleKey, params.RuleID),
		AgentID:   params.AgentID,
		Hostname:  params.Hostname,
		RuleName:  params.RuleName,
		Severity:  params.Severity,
		Title:     params.Title,
		MITRETech: params.MITRETech,
		Source:    params.Source,
	}

	sctx := params.Suppression

	// Our own containment changes the endpoint's firewall, which the
	// firewall-modification rules then detect. See self_remediation_suppression.go.
	// nil レシーバでも安全なので、構成されていない場合は素通りする。
	if p.selfRemediation.IsSelfInflicted(ctx, candidate) {
		return "", errAlertSuppressed
	}

	if p.suppression != nil {
		if suppressed, ruleName, ruleID := p.suppression.IsSuppressed(candidate, sctx); suppressed {
			slog.Debug("alert_pipeline: アラートが抑制されました",
				"suppression_rule", ruleName, "rule", params.RuleName, "agent", params.AgentID)
			if p.suppressionHit != nil {
				// 抑制の判断そのものは変えない（ここで失敗しても抑制は成立している）。
				// ただし黙って捨てると、抑制ルールの棚卸しで使うヒット数が実態より
				// 少なく見え、「効いていないルール」と誤って判断される。
				if err := p.suppressionHit.IncrHitCount(ctx, ruleID); err != nil {
					slog.Warn("alert_pipeline: 抑制ヒット数を数えられませんでした。"+
						"抑制は成立していますが、このルールのヒット数は実態より少なく出ます",
						"suppression_rule", ruleName, "rule_id", ruleID, "error", err)
				}
			}
			return "", errAlertSuppressed
		}
	}

	var alertID string
	var mitreTech *string
	if params.MITRETech != "" {
		mitreTech = &params.MITRETech
	}
	// tenant_id は端末のテナント（段階 0。store/alert_tenant.go）。書かないと列の DEFAULT が
	// 'system' の名乗りを既定テナントに読み替え、ほかのテナントの端末のアラートが既定
	// テナントに入っていた。返ってきた値は raw_event の鍵の範囲にも使う（storeRawEvent）。
	var tenantID string
	err := p.pool.QueryRow(ctx, `
		INSERT INTO alerts (agent_id, severity, status, title, description, mitre_technique, event_ids, source, event_time, rule_id, ai_mitre_tags, tenant_id, rule_key)
		VALUES ($1::uuid, $2, $3, $4, $5, $6, $7::uuid[], COALESCE(NULLIF($8::TEXT, ''), 'custom'), $9, $10::uuid, $11::text[],
		        `+store.AlertTenantFromAgentSQL("$1::uuid")+`,
		        `+store.AlertRuleKeySQL("$12::text")+`)
		RETURNING id, tenant_id::text
	`,
		nilStr(params.AgentID),
		params.Severity,
		params.Status,
		params.Title,
		params.Description,
		mitreTech,
		params.EventIDs,
		params.Source,
		params.EventTime,
		// 組み込みルールには行が無いので空 → NULL。**空文字を uuid に
		// 渡すと 22P02 で INSERT ごと落ちる**ので nilStr を通す。
		nilStr(params.RuleID),
		params.MITRETags,
		store.ResolveAlertRuleKey(params.RuleKey, params.RuleID),
	).Scan(&alertID, &tenantID)
	if err != nil {
		return "", err
	}
	p.storeRawEvent(ctx, alertID, tenantID, params.RawEvent)
	// 保存できたものだけを通知する。**通知は絞りの内側に置く** ——
	// 抑制されたアラートまで送ってしまうと、抑制ルールを作った意味が消える。
	p.notifyAlertCreated(alertID, params)
	return alertID, nil
}

// storeRawEvent は保存した行に raw_event を書く。
//
// ★**鍵のテナントは、行が実際に入ったテナント（RETURNING tenant_id）で決める。**
// この経路の ctx はテナントを持たない（名乗り = system）ので、ctx から鍵を引くと
// テナントが空になり、暗号化を有効にしていても平文で残る。行のテナントは列の
// DEFAULT が決めており（migration 452: 名乗りなら既定テナント）、読む側は行の
// tenant_id で復号するので、それと同じテナントで暗号化しないと読めなくなる。
// INSERT と同じ文で書くと行のテナントが分からないので、入れてから書く。
func (p *AlertPipeline) storeRawEvent(ctx context.Context, alertID, tenantID string, event map[string]interface{}) {
	stored := p.encodeRawEvent(ctx, tenantID, event)
	if stored == nil {
		return
	}
	if _, err := p.pool.Exec(ctx, `UPDATE alerts SET raw_event = $1 WHERE id = $2::uuid`, *stored, alertID); err != nil {
		slog.Warn("alert_pipeline: raw_event を書けませんでした。アラートは生イベント無しで残ります", "alert", alertID, "error", err)
		metrics.AlertInsertFailures.WithLabelValues("raw_event").Inc()
	}
}

// encodeRawEvent は raw_event 列に入れる値を作る。作れなければ NULL（アラート自体は残す）。
func (p *AlertPipeline) encodeRawEvent(ctx context.Context, tenantID string, event map[string]interface{}) *string {
	if len(event) == 0 {
		return nil
	}
	raw, err := json.Marshal(event)
	if err == nil && p.rawEventEncoder != nil {
		var stored *string
		stored, err = p.rawEventEncoder(ctx, tenantID, raw)
		if err == nil {
			return stored
		}
	}
	if err == nil {
		plain := string(raw)
		return &plain
	}
	// 生イベントが無くてもアラートは出す（検知を落とさない）。落ちたことは数える。
	slog.Warn("alert_pipeline: raw_event を作れませんでした。アラートは生イベント無しで保存します", "error", err)
	metrics.AlertInsertFailures.WithLabelValues("raw_event").Inc()
	return nil
}

// eventTimeFrom は flat map からイベントの発生時刻を取り出す。
//
// envelope は JSON から map[string]interface{} に読んでいるので、
// "timestamp" は time.Time ではなく **RFC3339 の文字列**で届く
// (flattenNormalizedEvent が envelope から写している)。
//
// 取れなければ nil を返す。**現在時刻で埋めない。** 埋めると
// 「発生時刻を知らない」が「たった今起きた」に化け、alerts.created_at を
// そのまま出していた元の不具合を列を増やして繰り返すことになる。
func eventTimeFrom(flat map[string]interface{}) *time.Time {
	if flat == nil {
		return nil
	}
	switch v := flat["timestamp"].(type) {
	case time.Time:
		return plausibleEventTime(v)
	case string:
		if v == "" {
			return nil
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
			if t, err := time.Parse(layout, v); err == nil {
				return plausibleEventTime(t)
			}
		}
	}
	return nil
}

// eventTimeFloor より前の時刻は「送られなかった」とみなす。
//
// ingestion は evt.GetTimestamp().AsTime() を載せるが、**protobuf の
// Timestamp が nil のとき AsTime() はゼロ値ではなく Unix epoch
// (1970-01-01T00:00:00Z) を返す。** IsZero() では弾けない。
// これを保存すると画面の経過時間が 56 年になり、AlertAge は最も重い
// 色 (72 時間超) で出す —— 時刻を送らない producer のアラートが
// すべて最優先に化ける。
//
// 実測 (検証EC2 2026-09-11): 直近 24 時間の events 1,928,795 件のうち
// 2000 年より前は 0 件、未来も 0 件。**今は起きていないが、起こらない
// わけではない**ので弾いておく。
var eventTimeFloor = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

// plausibleEventTime はありえない時刻を nil に落とす。nil は
// 「発生時刻を知らない」の意で、画面は検知時刻に落ちる。
func plausibleEventTime(t time.Time) *time.Time {
	if t.IsZero() || t.Before(eventTimeFloor) {
		return nil
	}
	// 未来は端末の時計ずれ。1 時間までは許して、それ以上は捨てる
	// (経過時間が負になり、バッジが常に「<1h」で固定される)。
	if t.After(time.Now().Add(time.Hour)) {
		return nil
	}
	return &t
}

// parseMITRETechFromTags extracts the first MITRE technique from Sigma tags.
// Tags are formatted as "attack.t1087.001" → returns "T1087.001".
func parseMITRETechFromTags(tags []string) string {
	for _, tag := range tags {
		lower := strings.ToLower(tag)
		if strings.HasPrefix(lower, "attack.t") {
			tech := strings.TrimPrefix(lower, "attack.")
			return strings.ToUpper(tech)
		}
	}
	return ""
}

// publishAlertCreated publishes to both "alert.created" and "alerts.new".
// "alert.created" is consumed by the API/frontend SSE stream.
// "alerts.new" is consumed by the SSE event stream, the event forwarder and webhooks.
func (p *AlertPipeline) publishAlertCreated(alertID string) {
	if p.nc == nil {
		return // NATS optional: publishing is best-effort telemetry, never block alert creation
	}
	payload, _ := json.Marshal(map[string]string{"alert_id": alertID})
	for _, subj := range []string{"alert.created", "alerts.new"} {
		if err := p.nc.Publish(subj, payload); err != nil {
			slog.Warn("alert_pipeline: failed to publish", "subject", subj, "alert_id", alertID, "error", err)
		}
	}
}

// publishIncidentCreated publishes an "incident.created" message to NATS.
func (p *AlertPipeline) publishIncidentCreated(incidentID, title string, severity int) {
	if p.nc == nil {
		return // NATS optional: publishing is best-effort telemetry
	}
	payload, _ := json.Marshal(map[string]interface{}{
		"incident_id": incidentID,
		"title":       title,
		"severity":    severity,
	})
	if err := p.nc.Publish("incident.created", payload); err != nil {
		slog.Warn("alert_pipeline: failed to publish incident.created", "incident_id", incidentID, "error", err)
	}
}

// ─── Event Flattening ────────────────────────────────────────

// flattenNormalizedEvent converts a NormalizedEvent envelope into a flat
// map[string]interface{} suitable for Sigma rule evaluation.
// It copies top-level metadata fields and merges the nested proto data payload.
func flattenNormalizedEvent(envelope map[string]interface{}) map[string]interface{} {
	flat := make(map[string]interface{}, len(envelope))
	// Copy top-level metadata.
	for _, k := range []string{"agent_id", "hostname", "platform", "type", "timestamp"} {
		if v, ok := envelope[k]; ok {
			flat[k] = v
		}
	}

	// Merge the nested data field (JSON-encoded proto Event).
	inner, _ := envelope["data"].(map[string]interface{})
	if inner == nil {
		return flat
	}

	// Format 1: protojson lowercase sub-object key ("file", "process", etc.)
	for _, key := range []string{"process", "file", "network", "dns", "registry", "auth"} {
		if sub, ok := inner[key].(map[string]interface{}); ok {
			for k, v := range sub {
				flat[k] = v
			}
			addPipelineSigmaAliases(flat)
			return flat
		}
	}
	// Format 2: standard encoding/json of proto oneof — {"Payload": {"File": {...}}}
	if payload, ok := inner["Payload"].(map[string]interface{}); ok {
		for _, key := range []string{"Process", "File", "Network", "Dns", "Registry", "Auth"} {
			if sub, ok := payload[key].(map[string]interface{}); ok {
				for k, v := range sub {
					flat[k] = v
				}
				addPipelineSigmaAliases(flat)
				return flat
			}
		}
	}
	// Format 3: flat event — copy directly.
	for k, v := range inner {
		flat[k] = v
	}
	addPipelineSigmaAliases(flat)
	return flat
}

// addPipelineSigmaAliases adds Sigma field name aliases to the flat event map.
func addPipelineSigmaAliases(flat map[string]interface{}) {
	// De-obfuscate the command line first (caret/quote/backtick stripping + encoded
	// PowerShell decode), so the alias below and Sigma evaluation see the effective
	// command. Appends, never replaces — see commandline_normalize.go.
	normalizeCommandLine(flat)

	aliases := map[string][]string{
		"imagePath":    {"Image", "image"},
		"commandLine":  {"CommandLine"},
		"processName":  {"ProcessName"},
		"pid":          {"ProcessId"},
		"dstIp":        {"DestinationIp", "dst_ip"},
		"dstPort":      {"DestinationPort", "dst_port"},
		"username":     {"User", "SubjectUserName"},
		"image_path":   {"Image", "image"},
		"command_line": {"CommandLine"},
		"process_name": {"ProcessName"},
		"ppid":         {"ParentProcessId"}, // SigmaHQ parent-pid correlation
		"dst_ip":       {"DestinationIp"},
		"dst_port":     {"DestinationPort"},
		// Network (Sysmon EID 3) fields SigmaHQ network_connection rules use.
		"hostname": {"DestinationHostname"}, // resolved-DNS destination name
		"protocol": {"Protocol"},
		"src_ip":   {"SourceIp"},
		"src_port": {"SourcePort"},
		"path":     {"TargetFilename", "FilePath"},
		"query":    {"QueryName"},
		// File operation: the proto FileEvent.action (create/modify/rename/…) must
		// be exposed as Operation so file rules using `Operation|contains` can fire.
		// Without this, rules like the /etc/passwd-write detection silently never match.
		"action":      {"Operation", "EventType"},
		"operation":   {"Operation"},
		"change_type": {"Operation"},
		// DNS query type for rules using `QueryType` (Sysmon) or `record_type`
		// (SigmaHQ dns category — same datum, the resolved record type A/AAAA/TXT/…).
		"queryType":  {"QueryType", "record_type"},
		"query_type": {"QueryType", "record_type"},
		// Parent process: aliased for ParentImage/ParentCommandLine rules (e.g. WMI
		// spawn, Office-spawns-script). These were inert for as long as the agent
		// telemetry carried no parent at all — ProcessEvent had ppid and nothing
		// else — so every ParentImage rule was structurally dark. The agent now
		// resolves the parent on the endpoint and ingestion writes parent_image /
		// parent_name, which is what the first two entries below carry.
		"parent_image":        {"ParentImage"},
		"parent_name":         {"ParentImage"},
		"parentImagePath":     {"ParentImage"},
		"parent_image_path":   {"ParentImage"},
		"parentProcessName":   {"ParentImage"},
		"parent_process":      {"ParentImage"},
		"parentCommandLine":   {"ParentCommandLine"},
		"parent_command_line": {"ParentCommandLine"},
		// 祖先の系統。**深さ 1 の親では区別できない誤検知を落とすため**に
		// エージェントが載せる（parent.go の Ancestry）。`ancestry` は結合
		// した文字列で、Sigma は `AncestorImages|contains` で見る。
		//
		// 実測 (2026-09-08): AWS SSM Patch Manager の IMDS アクセスは
		// curl の 3 段上にしか SSM が出てこないので、ParentImage では
		// 攻撃者の curl と区別できなかった。
		"ancestry":        {"AncestorImages"},
		"ancestor_images": {"AncestorImages"},
		// Cross-process injection (Sysmon EID8 CreateRemoteThread / EID10 ProcessAccess
		// field names). The Windows ETW thread sensor and the credential-access sensor
		// emit source_image/target_image; expose them under the Sysmon names so the
		// "Process Hollowing" (create_remote_thread) SigmaHQ rule can match.
		"source_image": {"SourceImage"},
		"target_image": {"TargetImage"},
		"source_pid":   {"SourceProcessId"},
		"target_pid":   {"TargetProcessId"},
		// DesiredAccess on the handle (Sysmon EID10 GrantedAccess). The
		// credential-access sensor emits it as access_mask and server-detect's
		// RuleEngine has mapped GrantedAccess→access_mask for a long time; this
		// pipeline never did, so every GrantedAccess-gated rule was inert on the api
		// side only — including the shipped "LSASS ダンプ" rule (T1003.001,
		// migration 003), which selects on GrantedAccess AND TargetImage and so
		// could not fire here at all. Same parity gap, and same fix, as logon_type
		// below. Found by TestMigrationSigmaFieldSupportInAPIEvaluator.
		"access_mask": {"GrantedAccess"},
		// Registry: expose key/value under the standard Sigma names. Following the
		// Sysmon convention, TargetObject is the key path and Details is the value
		// DATA (what persistence rules match on); value_name stays available raw.
		"keyPath":    {"TargetObject"},
		"key_path":   {"TargetObject"},
		"value_data": {"Details"},
		"valueData":  {"Details"},
		// Image/DLL load: standard Sigma names for sideloading rules.
		"image_loaded": {"ImageLoaded"},
		// 読み込んだ側のプロセスの実体（Sysmon EID7 の Image）。1.4.52 からの agent が
		// 送る。無ければ下の Image fallback が process_name から組み立てる（従来どおり）。
		// これが無かった間、`Image|startswith` で読み込み側を除外する image_load ルールは
		// `\MpCmdRun.exe` のような名前だけの Image に対して除外が空振りしていた。
		"process_image_path": {"Image"},
		"signature_status":   {"SignatureStatus"},
		"signer":             {"Signer", "Signature"}, // Sysmon EID7 Signature = signer subject
		"signed":             {"Signed"},              // SigmaHQ image_load `Signed: 'false'`
		// Script content: standard Sigma name for ScriptBlock/AMSI rules.
		"script_block_text": {"ScriptBlockText"},
		// PowerShell Module Logging (EventID 4103): the invoked commands + bound
		// parameters (payload) and the host/user/command context block. SigmaHQ
		// ps_module category rules (Invoke-Obfuscation launchers, malicious cmdlets,
		// in-memory compile) select on Payload/ContextInfo — the field-gap canary's
		// top residual inert cause on 2026-07-13 (Payload=22, ContextInfo=3).
		"payload":      {"Payload"},
		"context_info": {"ContextInfo"},
		// Named-pipe creation (Sysmon EID17 pipe_created): C2 frameworks (Cobalt Strike
		// & clones) use predictably-named SMB pipes (\msagent_/\postex_/\mojo. …). The
		// shipped "Cobalt Strike Beacon via Named Pipe" rule (critical, auto-isolate)
		// selects on PipeName — the last field-gap lever after 4103 (2026-07-13).
		"pipe_name": {"PipeName"},
		// PE VERSIONINFO: the Windows agent lifts these four strings off the
		// executable's version resource (best-effort). They map onto the Sysmon
		// process_creation field names that renamed-binary / LOLBin SigmaHQ rules
		// select on — measured 2026-07-02 as the largest inert cause once network
		// Initiated was handled (OriginalFileName 74, Description 12, Product 6,
		// Company 2 enabled rules referenced them with no source field).
		"original_file_name": {"OriginalFileName"},
		"file_description":   {"Description"},
		"product_name":       {"Product"},
		"company_name":       {"Company"},
		// Token integrity level: the Windows agent emits the Sysmon label
		// (Untrusted|Low|Medium|High|System) that UAC-bypass / privilege-escalation
		// rules gate on via IntegrityLevel.
		"integrity_level": {"IntegrityLevel"},
		// Logon session ID (Sysmon hex LUID, e.g. "0x3e7" = SYSTEM) for
		// elevated-shell / privilege-escalation rules gating on LogonId.
		"logon_id": {"LogonId"},
		// Working directory (Windows agent, PEB; trailing `\`). SigmaHQ rules that
		// flag a LOLBIN run with a non-system drive as its working directory
		// select on CurrentDirectory — and exclude the event when it is absent
		// (`CurrentDirectory: null`), so before the agent sent it those rules
		// could not fire at all (debt ledger P4-38).
		"current_directory": {"CurrentDirectory"},
		// Windows 4624/4625 LogonType (3=Network, 10=RDP, …). Ingestion emits it and
		// the detection-server RuleEngine already maps it, but this pipeline did not —
		// so every LogonType-gated rule was inert on the api side only. Parity fix.
		"logon_type": {"LogonType"},
	}
	// **別名を当てる順番を決めておく。** 同じ Sigma 名に複数の元がある
	// （ParentImage ← parent_image / parent_name …）。先に書いた方が勝つので、
	// map をそのまま回すと**どちらが勝つかが毎回変わる**。
	//
	// 実測 (2026-10-23、検証EC2): Linux Cron Persistence の除外
	// `ParentImage|endswith: /cron` が、同じイベントで当たったり外れたりした。
	// parent_name の "cron" が先に入ると、下の basename 正規化で `\cron` になり、
	// `/cron` で終わらない。**フルパスを持つ元を名前より先に当てる。**
	for _, protoField := range orderedAliasSources(aliases) {
		sigmaNames := aliases[protoField]
		if val, ok := flat[protoField]; ok {
			for _, name := range sigmaNames {
				if _, exists := flat[name]; !exists {
					flat[name] = val
				}
			}
		}
	}

	// Sysmon-style combined Hashes field. SigmaHQ process_creation/image_load rules
	// very frequently match `Hashes|contains: <md5/sha256>` (or the labelled form),
	// but we collect md5/sha1/sha256 as separate fields — synthesize the combined
	// "MD5=..,SHA1=..,SHA256=.." string so those rules can fire (labelled form makes
	// both `Hashes|contains: SHA256=x` and `Hashes|contains: <rawhash>` match).
	if _, exists := flat["Hashes"]; !exists {
		parts := make([]string, 0, 3)
		if v, ok := flat["md5"].(string); ok && v != "" {
			parts = append(parts, "MD5="+v)
		}
		if v, ok := flat["sha1"].(string); ok && v != "" {
			parts = append(parts, "SHA1="+v)
		}
		if v, ok := flat["sha256"].(string); ok && v != "" {
			parts = append(parts, "SHA256="+v)
		}
		if len(parts) > 0 {
			flat["Hashes"] = strings.Join(parts, ",")
		}
	}

	// Image fallback: network/image_load events carry only process_name (no full
	// image_path), but SigmaHQ rules match `Image|endswith: '\proc.exe'`. Set Image
	// from process_name only when image_path's alias didn't already populate it, so
	// process_creation rules keep the full path.
	if _, exists := flat["Image"]; !exists {
		if pn, ok := flat["process_name"].(string); ok && pn != "" {
			flat["Image"] = pn
		}
	}

	// Basename normalization for Image/ParentImage. The Windows NT Kernel Logger
	// often reports ImageFileName as a bare basename ("bitsadmin.exe") for
	// short-lived processes that exited before the full path could be enriched. But
	// most SigmaHQ/Sysmon process rules match `Image|endswith: '\proc.exe'` (leading
	// backslash) — and a bare basename does NOT end with "\proc.exe", so those rules
	// silently never fire on basename-only telemetry. This was the break found
	// 2026-06-25: built-in rules using `Image|endswith: \X.exe` were inert in
	// production while older `Image|contains: X.exe` rules worked. Prepend a
	// separator to a bare basename so `endswith \X` matches; `contains` and
	// `endswith X` rules are unaffected (still a substring/suffix).
	for _, key := range []string{"Image", "ParentImage"} {
		if v, ok := flat[key].(string); ok && v != "" && !strings.ContainsAny(v, `\/`) {
			flat[key] = `\` + v
		}
	}

	// Registry EventType in Sysmon vocabulary. SigmaHQ registry_event rules match
	// `EventType: SetValue|CreateKey|DeleteValue|DeleteKey`, but our registry events
	// carry operation = create|modify|delete. Translate so those rules can fire.
	if _, exists := flat["EventType"]; !exists {
		if op, ok := flat["operation"].(string); ok {
			switch op {
			case "modify":
				flat["EventType"] = "SetValue"
			case "create":
				flat["EventType"] = "CreateKey"
			case "delete":
				flat["EventType"] = "DeleteValue"
			}
		}
	}

	// Sysmon registry EventID. SigmaHQ registry_event rules occasionally gate on
	// EventID:[12,13] (12 = key create/delete, 13 = value set) instead of the
	// EventType label — the Azorult localNETService persistence rule is one. Our
	// registry events carry operation; map it to the numeric EventID. Gated on
	// key_path so only registry events get a registry EventID (a file event, which
	// also carries `operation`, keeps its own event semantics).
	if _, exists := flat["EventID"]; !exists {
		if _, isRegistry := flat["key_path"]; isRegistry {
			if op, ok := flat["operation"].(string); ok {
				switch op {
				case "modify":
					flat["EventID"] = "13"
				case "create", "delete":
					flat["EventID"] = "12"
				}
			}
		}
	}

	// Security-log EventID for AUTH events. Ingestion flattens an AuthEvent to
	// username/action/success/source_ip/auth_method/logon_type — it does NOT carry
	// the numeric event ID, while essentially every `service: security` Sigma rule
	// (ours and SigmaHQ's) selects on `EventID: 4625` / 4624 / 4672. The whole
	// class was therefore unreachable from agent telemetry: the shipped
	// brute-force rule could not match a single event the product has ever
	// produced, and a 2026-07-20 audit still recorded it as "field-supported"
	// because EventID *is* derived — for registry events only. Derive it here from
	// the action, mirroring the registry block above.
	//
	// Gated on `auth_method`, which only the auth flat map carries, so a process or
	// file event that happens to have an `action` never acquires a logon EventID.
	// NOTE — a Security-log EventID (4624/4625/4672) and TargetUserName are
	// deliberately NOT derived for auth events, even though every `service: security`
	// Sigma rule selects on them and our auth telemetry carries the equivalent data
	// in `action`/`username`.
	//
	// SupportedSigmaFields() is not merely descriptive: the curate service gates on
	// it (curate_service.go) to decide which SigmaHQ rules get ENABLED into the
	// `rules` table — and those rules are evaluated by the detection server's
	// RuleEngine, whose own FieldMappings have no entry for EventID or
	// TargetUserName. Deriving them here would therefore mark a whole class of rules
	// field-supported, enable them, and leave them unable to resolve the field in the
	// engine that actually runs them: a curate false-green, which is the exact
	// failure mode P5-7 was opened for.
	//
	// Reviving that class needs the mapping added to BOTH engines, plus a check that
	// the rules are not per-event blanket matches (the 4625 rule removed from
	// sigma_builtins.go on 2026-08-04 was one). Tracked, not done here.
	//
	// ── 2026-08-14: 4765/4766 だけを開けた ──
	//
	// AuthEvent がワイヤ上に event_id を持つようになったので(proto 変更)、
	// **アカウント操作イベントに限って** Sigma の EventID に写す。
	//
	// なぜ全部開けないか。上の段落がそのまま理由である: curate が
	// SupportedSigmaFields() を見て SigmaHQ の `service: security` ルールを
	// enabled にしており、EventID を全 auth イベントに与えると
	// **`EventID: 4624` を選ぶルール群が一斉に生き返る**。ログオンのたびに鳴る形が
	// 混ざるので、開けるならアラート量の実測(FP ソーク)が要る。ここでは測っていない。
	//
	// 4765/4766 に限れば話が違う。SID-History の付与は正常系では**ほぼ起きない**
	// (ドメイン移行時のみ)ので、ログオンのような常時発生する土台を持たない。
	// また T1134.005 はこの 2 つ以外に痕跡を残さないため、開けなければ検知手段が
	// 存在しないという状態が続く。
	//
	// 許可リストにしてあるのは、後から「全部開ける」に切り替えるときに
	// **この判断を通らずには変えられない**ようにするためである。
	if _, exists := flat["EventID"]; !exists {
		if _, isAuth := flat["auth_method"]; isAuth {
			if id, ok := toFloat64(flat["event_id"]); ok && sigmaExposedAuthEventIDs[uint64(id)] {
				flat["EventID"] = strconv.FormatUint(uint64(id), 10)
			}
		}
	}

	// Sysmon-style TargetObject includes the value name (e.g. ...\Winlogon\Shell),
	// but our registry events carry the key path and value name separately. Append
	// the value name so value-qualified SigmaHQ rules (Winlogon\Shell, \Userinit,
	// IFEO\<img>\Debugger, …) match. `contains` rules that key on the path are
	// unaffected (still a substring).
	if kp, ok := flat["key_path"].(string); ok && kp != "" {
		if vn, ok := flat["value_name"].(string); ok && vn != "" {
			flat["TargetObject"] = kp + `\` + vn
		}
	}

	// Sysmon network Initiated (bool as string "true"/"false"). SigmaHQ
	// network_connection rules very frequently match `Initiated: 'true'` (outbound,
	// host-initiated), but we carry direction = outbound|inbound. Translate so those
	// rules can fire — measured 2026-07-02 as the 2nd-largest inert cause (41 enabled
	// rules referenced Initiated with no source field).
	if _, exists := flat["Initiated"]; !exists {
		if dir, ok := flat["direction"].(string); ok {
			switch strings.ToLower(dir) {
			case "outbound", "egress", "out":
				flat["Initiated"] = "true"
			case "inbound", "ingress", "in":
				flat["Initiated"] = "false"
			}
		}
	}

	// SourceIsIpv6 (Sysmon network EID 3, bool as string). SigmaHQ
	// network_connection rules gate on it (e.g. the WinRM 5985/5986 remote-
	// PowerShell rule keys `SourceIsIpv6: 'false'`). It is derivable from the
	// source IP with no extra telemetry: an IPv6 literal contains a colon, IPv4
	// does not.
	if _, exists := flat["SourceIsIpv6"]; !exists {
		if src, ok := flat["src_ip"].(string); ok && src != "" {
			flat["SourceIsIpv6"] = strconv.FormatBool(strings.Contains(src, ":"))
		}
	}

	// DNS `answer` (SigmaHQ dns category). Our DNS events carry the resolved
	// records as an `answers` array; expose the joined form so `answer|contains`
	// rules (e.g. TXT responses carrying "IEX"/"Invoke-Expression") can match.
	if _, exists := flat["answer"]; !exists {
		if s := joinStringList(flat["answers"]); s != "" {
			flat["answer"] = s
		}
	}
}

// joinStringList renders a []string / []interface{} field (e.g. DNS answers,
// after a JSON round-trip through NATS) as a single space-joined string, or ""
// when the value is absent or not a list of strings.
func joinStringList(v interface{}) string {
	switch list := v.(type) {
	case []string:
		return strings.Join(list, " ")
	case []interface{}:
		parts := make([]string, 0, len(list))
		for _, e := range list {
			if s, ok := e.(string); ok {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, " ")
	}
	return ""
}

// ─── Utility helpers ─────────────────────────────────────────

// severityIntToLabel converts an integer severity (1-10) to a label string.
func severityIntToLabel(sev int) string {
	switch {
	case sev >= 9:
		return "critical"
	case sev >= 7:
		return "high"
	case sev >= 4:
		return "medium"
	default:
		return "low"
	}
}

// sigmaLevelToInt converts a Sigma level string to an integer severity (1-10).
func sigmaLevelToInt(level string) int {
	switch level {
	case "critical":
		return 10
	case "high":
		return 8
	case "medium":
		return 5
	case "low":
		return 3
	case "informational":
		return 1
	default:
		return 3
	}
}

// toFloat64 converts common numeric types to float64.
func toFloat64(v interface{}) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case int32:
		return float64(n), true
	}
	return 0, false
}

// nilStr returns nil if s is empty, otherwise s (for pgx UUID parameters).
func nilStr(s string) interface{} {
	if s == "" {
		return nil
	}
	return s
}

// subjectLabel は subject を、値域の閉じたラベルへ畳む。
// `events.<エージェント>.<種別>` の種別部分だけを使い、
// eventTypeCategories に無いものは "other" にまとめる。
func subjectLabel(subject string) string {
	i := strings.LastIndex(subject, ".")
	if i < 0 || i+1 >= len(subject) {
		return "other"
	}
	evType := subject[i+1:]
	if _, ok := eventTypeCategories[evType]; !ok {
		return "other"
	}
	return evType
}

// aliasSourcesFirst は、同じ Sigma 名に当たる元のうち先に当てるもの。
// フルパス（parent_image）を名前（parent_name）より、結合した文字列の系統
// （ancestry）を配列（ancestor_images）より先に置く。
var aliasSourcesFirst = []string{
	"parent_image", "parent_image_path", "parentImagePath",
	"ancestry",
}

// orderedAliasSources は別名の元を決まった順で返す: aliasSourcesFirst、
// 残りは名前順。
func orderedAliasSources(aliases map[string][]string) []string {
	out := make([]string, 0, len(aliases))
	seen := make(map[string]bool, len(aliasSourcesFirst))
	for _, k := range aliasSourcesFirst {
		if _, ok := aliases[k]; ok {
			out = append(out, k)
			seen[k] = true
		}
	}
	rest := make([]string, 0, len(aliases))
	for k := range aliases {
		if !seen[k] {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	return append(out, rest...)
}
