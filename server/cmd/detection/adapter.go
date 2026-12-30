// Package main provides the detection engine server.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/edr-platform/server/internal/detection"
	"github.com/edr-platform/server/internal/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

// storeAdapter adapts *store.AlertStore to satisfy detection.AlertStore and detection.DetectionStore.
type storeAdapter struct {
	alertStore    *store.AlertStore
	incidentStore *store.IncidentStore
	pool          *pgxpool.Pool
}

// newStoreAdapter wraps a store.AlertStore to satisfy detection interfaces.
func newStoreAdapter(s *store.AlertStore, pool *pgxpool.Pool) *storeAdapter {
	return &storeAdapter{alertStore: s, pool: pool}
}

// setIncidentStore attaches an IncidentStore so AutoCreateIncident can be used.
func (a *storeAdapter) setIncidentStore(is *store.IncidentStore) {
	a.incidentStore = is
}

// CreateCorrelationIncident satisfies detection.IncidentCreator. It creates an
// incident summarising an agent's correlated activity (the set of MITRE
// techniques it triggered within the window) and returns the new incident ID.
// Title/severity are built by detection.BuildCorrelationIncidentContent so a
// multi-technique kill chain is a single, higher-severity case rather than N
// per-technique fragments.
func (a *storeAdapter) CreateCorrelationIncident(ctx context.Context, agentID string, signals []detection.TechniqueSignal, alertCount int) (string, error) {
	if a.incidentStore == nil {
		return "", fmt.Errorf("CreateCorrelationIncident: incidentStore が設定されていません")
	}

	// エージェントのホスト名を取得（取得失敗時は UUID をフォールバックとして使用）
	displayName := agentID
	if a.pool != nil {
		var hostname string
		if err := a.pool.QueryRow(ctx,
			`SELECT COALESCE(hostname, '') FROM agents WHERE id = $1::uuid`, agentID,
		).Scan(&hostname); err == nil && hostname != "" {
			displayName = hostname
		}
	}

	title, description, severity := detection.BuildCorrelationIncidentContent(displayName, signals, alertCount)
	inc := &store.Incident{
		Title:       title,
		Description: description,
		Severity:    severity,
		Status:      "open",
	}
	// 端末のテナントに作る（段階 0）。紐付けるアラートは SaveAlert が端末のテナントに
	// 書いているので、インシデントも揃えないとテナントをまたいだ紐付けになる。
	// 引けなければ ""（列の既定 ＝ 今までどおり）。
	tenant, err := store.LookupAgentTenant(ctx, a.pool, agentID)
	if err != nil {
		slog.Warn("CreateCorrelationIncident: 端末のテナントを引けません。既定のテナントに作ります",
			"agent_id", agentID, "error", err)
	}
	return a.incidentStore.InsertInTenant(ctx, inc, tenant)
}

// EscalateCorrelationIncident satisfies detection.IncidentCreator. It raises an
// existing case's title and severity when later activity is broader than what the
// case was opened with. **引き上げるだけで、下げない。**
//
// ★**再利用を 1 時間から「開いている限り」へ延ばしたので要る。**
//
// 以前は窓ごとに新しいインシデントが立っていたので、後から来た多段攻撃は
// それ自身の重大度 9-10 のインシデントになっていた。吸収するようにすると、
// 同じ活動が**ケースを立てたときの重大度のまま**になる。
// **積み上がりを直すために重大事案の信号を消しては本末転倒である。**
func (a *storeAdapter) EscalateCorrelationIncident(ctx context.Context, incidentID, agentID string,
	signals []detection.TechniqueSignal, alertCount int) error {
	if a.pool == nil {
		return fmt.Errorf("EscalateCorrelationIncident: pool が設定されていません")
	}

	displayName := agentID
	var hostname string
	if err := a.pool.QueryRow(ctx,
		`SELECT COALESCE(hostname, '') FROM agents WHERE id = $1::uuid`, agentID,
	).Scan(&hostname); err == nil && hostname != "" {
		displayName = hostname
	}

	title, _, severity := detection.BuildCorrelationIncidentContent(displayName, signals, alertCount)
	basis := detection.CorrelationSeverity(signals)

	// ★**`WHERE severity < $3` で引き上げだけにする。**
	//
	// 読んでから書く形にすると、5 分ごとの走行が重なったときに低い側が
	// 勝ち得る。**述語で絞れば読み出しが要らず、競合もしない。**
	//
	// 説明欄は**置き換えずに追記する**。`IncidentEscalator` と
	// `StaleIncidentCloser` が同じ欄に印を書いており
	// （`[自動エスカレーション]` / `[自動クローズ]`）、置き換えると
	// それらの記録が消える。
	tag, err := a.pool.Exec(ctx, `
		UPDATE incidents
		   SET title       = $2,
		       severity    = $3,
		       description = COALESCE(description, '') || $4,
		       updated_at  = NOW()
		 WHERE id = $1::uuid
		   AND severity < $3`,
		incidentID, title, severity,
		"\n\n[自動エスカレーション] "+time.Now().Format("2006-01-02 15:04:05")+
			": 同じケースに、より重い活動が加わりました（MITRE テクニック "+
			fmt.Sprintf("%d 個, アラート %d 件, 構成アラートの最大 %d, 後段の戦術 %d 個",
				len(signals), alertCount, basis.Peak, len(basis.LateTactics))+
			"）。重大度を "+fmt.Sprintf("%d", severity)+" へ引き上げ、題名を測り直しました。")
	if err != nil {
		return fmt.Errorf("EscalateCorrelationIncident: %w", err)
	}
	if tag.RowsAffected() > 0 {
		// **引き上げた事実は必ず出す。** 画面の重大度が後から変わるので、
		// 「いつ・何が理由で上がったのか」を追えないと事故と区別がつかない。
		slog.Info("CorrelationEngine: 相関インシデントの重大度を引き上げました",
			"incident_id", incidentID, "agent_id", agentID,
			"severity", severity, "signals", signals, "alert_count", alertCount)
	}
	return nil
}

// LinkAlerts satisfies detection.IncidentCreator. It attaches the constituent
// alert IDs to the incident so an analyst can drill down from the correlated
// case to its underlying alerts. Idempotent (LinkAlert uses ON CONFLICT DO
// NOTHING); blanks are skipped.
func (a *storeAdapter) LinkAlerts(ctx context.Context, incidentID string, alertIDs []string) error {
	if a.incidentStore == nil {
		return fmt.Errorf("LinkAlerts: incidentStore が設定されていません")
	}
	for _, id := range alertIDs {
		if id == "" {
			continue
		}
		if err := a.incidentStore.LinkAlert(ctx, incidentID, id); err != nil {
			return err
		}
	}
	return nil
}

// GetRecentEvents satisfies detection.AlertStore.
// It queries the events table for recent entries for the given agent.
func (a *storeAdapter) GetRecentEvents(agentID string, limit int) ([]detection.EventSummary, error) {
	if a.pool == nil {
		return nil, nil
	}
	// **名乗りが要ります。** インターフェースが ctx を取らないので、ここは
	// `context.Background()` から作り直しています —— テナントも名乗りも
	// 持たない ctx です。`events` はビューでテナントを絞るようになったので
	// （migration 469）、名乗らないと **0 行**が返り、エンリッチメントは
	// 「この端末には何も起きていない」と読みます。**エラーは出ません。**
	// 検知はテナントを跨ぐ背景の仕事なので、名乗るのが正しい姿です。
	ctx, cancel := context.WithTimeout(store.WithSystemAccess(context.Background()), 10*time.Second)
	defer cancel()

	rows, err := a.pool.Query(ctx, `
		SELECT event_type, raw_data, "time"
		FROM events
		WHERE agent_id = $1
		ORDER BY "time" DESC
		LIMIT $2`, agentID, limit)
	if err != nil {
		return nil, fmt.Errorf("GetRecentEvents: %w", err)
	}
	defer rows.Close()

	var summaries []detection.EventSummary
	for rows.Next() {
		var eventType string
		var rawData []byte
		var ts time.Time
		if err := rows.Scan(&eventType, &rawData, &ts); err != nil {
			continue
		}
		var data map[string]interface{}
		_ = json.Unmarshal(rawData, &data)
		summaries = append(summaries, detection.EventSummary{
			Type:      eventType,
			Timestamp: ts,
			Summary:   summarizeRaw(eventType, data),
		})
	}
	// 部分結果を完全な一覧として返さない（scan_truncation_guard_test.go 参照）
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return summaries, nil
}

// summarizeRaw builds a one-line summary from raw event data for AI context.
func summarizeRaw(eventType string, data map[string]interface{}) string {
	if data == nil {
		return eventType
	}
	str := func(key string) string {
		if v, ok := data[key]; ok {
			return fmt.Sprintf("%v", v)
		}
		return ""
	}
	switch eventType {
	case "process":
		img := str("image")
		cmd := str("cmdline")
		if cmd != "" {
			return img + " " + cmd
		}
		return img
	case "file":
		return str("operation") + " " + str("path")
	case "network":
		dst := str("dst_ip")
		port := str("dst_port")
		if port != "" {
			return dst + ":" + port
		}
		return dst
	case "dns":
		return str("query")
	case "registry":
		return str("operation") + " " + str("key")
	default:
		for _, k := range []string{"image", "path", "dst_ip", "query", "key"} {
			if v := str(k); v != "" {
				return v
			}
		}
		return eventType
	}
}

// GetAlertHistory satisfies detection.AlertStore.
func (a *storeAdapter) GetAlertHistory(agentID string, days int) ([]detection.AlertSummary, error) {
	// **ここは events の変更より前から壊れていました。** `alerts` は
	// migration 453 で抜け道を落としてあるので、名乗らない ctx から引くと
	// 0 行です —— つまり「過去のアラート履歴」を材料にする判定は、この
	// 経路では常に履歴なしで動いていました。GetRecentEvents と同じ理由で
	// 名乗ります。
	ctx, cancel := context.WithTimeout(store.WithSystemAccess(context.Background()), 10*time.Second)
	defer cancel()

	rows, err := a.alertStore.GetAlertHistory(ctx, agentID, days)
	if err != nil {
		return nil, fmt.Errorf("GetAlertHistory: %w", err)
	}

	summaries := make([]detection.AlertSummary, len(rows))
	for i, r := range rows {
		summaries[i] = detection.AlertSummary{
			Title:     r.Title,
			Severity:  r.Severity,
			CreatedAt: r.CreatedAt,
			Status:    r.Status,
		}
	}
	return summaries, nil
}

// SaveAlert satisfies detection.DetectionStore.
func (a *storeAdapter) SaveAlert(ctx context.Context, alert *detection.StoredAlert) error {
	sa := &store.StoredAlert{
		ID:           alert.ID,
		AgentID:      alert.AgentID,
		Hostname:     alert.Hostname,
		OS:           alert.OS,
		Severity:     alert.Severity,
		Status:       alert.Status,
		Title:        alert.Title,
		Source:       alert.Source,
		RuleKey:      alert.RuleKey,
		AnomalyScore: &alert.AnomalyScore,
		// スコアの由来も一緒に運ぶ。落とすと列が NULL になり、ボードは
		// そのアラートをスコアの集計から外す（黙って 0 にはしない）。
		AnomalySource: alert.AnomalySource,
		CreatedAt:     alert.CreatedAt,
		UpdatedAt:     alert.UpdatedAt,
	}
	if alert.RuleID != "" {
		sa.RuleID = &alert.RuleID
	}
	if alert.RuleName != "" {
		sa.RuleName = &alert.RuleName
	}
	if alert.Description != "" {
		sa.Description = &alert.Description
	}
	if alert.MITRETech != "" {
		sa.MITRETech = &alert.MITRETech
	}
	// Full ATT&CK technique set → ai_mitre_tags (TEXT[]), so a correlation alert
	// credits every technique it detected. The alerts read path scans this as
	// []string (see store.scanAlert).
	sa.AIMITRETags = alert.MITRETags
	sa.EventIDs = alert.EventIDs
	// 発生時刻を落とさない。ここで落とすと列は NULL のままになり、
	// 画面は「発生時刻を知らない」として検知時刻に落ちる —— 実際には
	// 取れているのに、である。**この行が本体の修正の生死を握る。**
	sa.EventTime = alert.EventTime
	if len(alert.RawEvent) > 0 {
		sa.RawEvent = alert.RawEvent
	}
	return a.alertStore.SaveAlert(ctx, sa)
}

// UpdateAlert satisfies detection.DetectionStore.
func (a *storeAdapter) UpdateAlert(ctx context.Context, id string, update detection.AlertUpdate) error {
	var analysisUpdate *store.AIAnalysisUpdate
	if update.AIAnalysis != nil {
		an := update.AIAnalysis
		mitreTags := make([]string, 0, len(an.AttackTechniques))
		for _, t := range an.AttackTechniques {
			mitreTags = append(mitreTags, t.ID)
		}
		analysisUpdate = &store.AIAnalysisUpdate{
			IsThreat:    an.IsThreat,
			Severity:    an.Severity,
			Confidence:  an.Confidence,
			ThreatName:  an.ThreatName,
			Summary:     an.Summary,
			Report:      an.DetailedReport,
			AttackChain: an.AttackChain,
			MITRETags:   mitreTags,
		}
	}
	return a.alertStore.UpdateAlert(ctx, id, update.Status, analysisUpdate)
}

// GetAlert satisfies detection.DetectionStore.
func (a *storeAdapter) GetAlert(ctx context.Context, id string) (*detection.StoredAlert, error) {
	sa, err := a.alertStore.GetAlert(ctx, id)
	if err != nil {
		return nil, err
	}

	da := &detection.StoredAlert{
		RuleKey:   sa.RuleKey,
		ID:        sa.ID,
		AgentID:   sa.AgentID,
		Hostname:  sa.Hostname,
		OS:        sa.OS,
		Severity:  sa.Severity,
		Status:    sa.Status,
		Title:     sa.Title,
		EventIDs:  sa.EventIDs,
		CreatedAt: sa.CreatedAt,
		UpdatedAt: sa.UpdatedAt,
	}
	if sa.RuleID != nil {
		da.RuleID = *sa.RuleID
	}
	if sa.RuleName != nil {
		da.RuleName = *sa.RuleName
	}
	if sa.Description != nil {
		da.Description = *sa.Description
	}
	if sa.MITRETech != nil {
		da.MITRETech = *sa.MITRETech
	}
	if sa.AnomalyScore != nil {
		da.AnomalyScore = *sa.AnomalyScore
	}
	return da, nil
}

// ListActiveSuppressions satisfies detection.SuppressionLoader.
//
// クエリの実体は internal/detection の PoolSuppressionLoader に移した
// (2026-08-14)。server-api の AlertPipeline も抑制を見るようになり、同じ SQL が
// 2 箇所に必要になったためである。**両プロセスが同じ行・同じ解釈を見ること**が
// 抑制では特に効く——片方でだけ抑制されると、運用者からは「効いたり効かなかったり
// する」としか見えない。
func (a *storeAdapter) ListActiveSuppressions(ctx context.Context) ([]detection.SuppressionRule, error) {
	return detection.NewPoolSuppressionLoader(a.pool).ListActiveSuppressions(ctx)
}

// ListActiveIOCs satisfies detection.IOCLoader.
// Loads all active IOC entries for the in-memory cache.
func (a *storeAdapter) ListActiveIOCs(ctx context.Context) ([]detection.IOCRecord, error) {
	rows, err := a.pool.Query(ctx, `
		SELECT id, type, value, COALESCE(description,''), severity, COALESCE(confidence,50),
		       COALESCE(match_scope, 'any'), array_to_string(feed_hosts, ','),
		       COALESCE(tenant_id::text, '')
		FROM ioc_entries
		WHERE is_active = TRUE`)
	if err != nil {
		return nil, fmt.Errorf("ListActiveIOCs: %w", err)
	}
	defer rows.Close()

	// 配布元の組み合わせは十数通りしか無いので、同じ文字列を共有させる
	// （百万件に 1 本ずつ持たせると、それだけで数十 MB になる）。
	hostsSeen := map[string]string{}
	var records []detection.IOCRecord
	for rows.Next() {
		var r detection.IOCRecord
		if err := rows.Scan(&r.ID, &r.Type, &r.Value, &r.Description, &r.Severity, &r.Confidence, &r.MatchScope, &r.FeedHosts, &r.TenantID); err == nil {
			if shared, ok := hostsSeen[r.FeedHosts]; ok {
				r.FeedHosts = shared
			} else {
				hostsSeen[r.FeedHosts] = r.FeedHosts
			}
			records = append(records, r)
		}
	}
	return records, nil
}

// IsolateAgent satisfies detection.RiskCommander.
// It updates the agent status directly and records the isolation metadata.
func (a *storeAdapter) IsolateAgent(ctx context.Context, agentID, reason string) error {
	_, err := a.pool.Exec(ctx, `
		UPDATE agents
		SET status = 'isolated',
		    isolated_at = NOW(),
		    isolated_reason = $2,
		    isolated_by = 'risk_monitor',
		    updated_at = NOW()
		WHERE id = $1::uuid AND status != 'isolated'`,
		agentID, reason,
	)
	return err
}

// SaveResponseAction satisfies detection.DetectionStore.
func (a *storeAdapter) SaveResponseAction(ctx context.Context, action *detection.ResponseActionLog) error {
	row := &store.ResponseActionRow{
		ID:         action.ID,
		AgentID:    action.AgentID,
		ActionType: action.ActionType,
		ExecutedBy: action.ExecutedBy,
		Success:    action.Success,
		ExecutedAt: action.ExecutedAt,
	}
	if action.AlertID != "" {
		row.AlertID = &action.AlertID
	}
	if action.Target != "" {
		row.Target = &action.Target
	}
	if action.Reason != "" {
		row.Reason = &action.Reason
	}
	if action.Error != "" {
		row.ErrorMsg = &action.Error
	}
	return a.alertStore.SaveResponseAction(ctx, row)
}

// StandbyAlertExists satisfies detection.StandbyAlertLookup: whether the api's
// stateful-detector standby already wrote this event's alert (台帳 P5-25).
func (a *storeAdapter) StandbyAlertExists(ctx context.Context, agentID, title, description string, at time.Time, window time.Duration) (bool, error) {
	if a.pool == nil {
		return false, nil
	}
	return store.AlertExistsNear(ctx, a.pool, agentID, title, description, detection.AlertSourceStatefulStandby, at, window)
}
