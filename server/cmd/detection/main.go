// EDR Platform - Detection Engine Server
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	nethttppprof "net/http/pprof"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/edr-platform/server/internal/aiconsent"
	"github.com/edr-platform/server/internal/behavioral"
	"github.com/edr-platform/server/internal/detection"
	detectionrules "github.com/edr-platform/server/internal/detection/rules"
	"github.com/edr-platform/server/internal/health"
	"github.com/edr-platform/server/internal/isolation"
	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/ml"
	"github.com/edr-platform/server/internal/natsstream"
	"github.com/edr-platform/server/internal/notification"
	"github.com/edr-platform/server/internal/safego"
	"github.com/edr-platform/server/internal/scheduler"
	"github.com/edr-platform/server/internal/store"
	"github.com/edr-platform/server/internal/tick"
	"github.com/nats-io/nats.go"
)

// Version, BuildDate, Commit はビルド時に埋め込む（server/Dockerfile の -ldflags）。
// api だけが持っていたので、ingestion・detection がどの世代で動いているかは
// コンテナのタグからしか分からなかった。タグは付け替えられるので証拠にならない。
var (
	Version   = "dev"
	BuildDate = ""
	Commit    = "unknown"
)

func main() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// ─── Config ───────────────────────────────────────────────
	natsURL := getEnv("NATS_URL", "nats://localhost:4222")
	claudeAPIKey := getEnv("CLAUDE_API_KEY", "")
	claudeModel := getEnv("CLAUDE_MODEL", "claude-opus-4-6")
	autoResponse := getEnv("AUTO_RESPONSE_ENABLED", "true") == "true"
	aiEnabled := getEnv("AI_ANALYSIS_ENABLED", "true") == "true"
	// 通知の「詳細を見る」リンクの起点。**利用者がブラウザで開く URL**
	// (フロントエンド) であって、API のアドレスではない。api と同じ順序で
	// 読む —— FRONTEND_URL が最優先で、無ければ EDR_BASE_URL。
	frontendURL := getEnv("FRONTEND_URL", getEnv("EDR_BASE_URL", "http://localhost:3000"))

	// ─── Database ─────────────────────────────────────────────
	// Prefer the non-superuser edr_app runtime role when APP_DATABASE_URL is
	// set (RLS tenant isolation — migration 325). Falls back to DATABASE_URL
	// when unset.
	//
	// 検知エンジンは全テナントのイベントを突き合わせるので、**全テナントを
	// 名乗ります**（migration 450）。以前は「app.tenant_id を張らないので
	// エスケープ節が通す」形でした —— **設定し忘れと同じ形**だったので、
	// 名乗る側に変えています。挙動は変わりません（抜け道はまだ残って
	// います）。
	ctx = store.WithSystemAccess(ctx)
	appDBURL, err := detectionDatabaseURL(ctx)
	if err != nil {
		slog.Error("データベースの接続先を決められません", "error", err)
		os.Exit(1)
	}
	db, err := store.Connect(ctx, appDBURL)
	if err != nil {
		slog.Error("データベース接続に失敗しました", "error", err)
		os.Exit(1)
	}
	defer db.Close()
	slog.Info("データベースに接続しました")

	// **どこまでスキーマが進んでいるかを、起動時に一度言う。**
	//
	// ★ detection は migration を流さない —— 流すのは `cmd/api` の
	// `RUN_MIGRATIONS=true` だけである。つまりこのプロセスは、自分が要る表が
	// 在るかどうかを知らないまま起動できる。実測 (2026-09-24): migration 487
	// (`scheduler_leases`) が無い配備では、`tick.Exclusive` を使う 7 本の
	// ワーカー（heartbeat_monitor / correlation_engine / risk_action_monitor /
	// anomaly_detector / insider_threat_detector / network_anomaly_detector /
	// retro_rule_hunter）が**一度も走らなかった**。
	//
	// 表が無くても仕事は走るようにした（`internal/tick` の 42P01 の扱い）が、
	// 排他が効いていないことと、スキーマが遅れていること自体は残る。
	// **数は DB から読む** ので、古いイメージのバージョン文字列と違って
	// 食い違いを誤魔化せない。
	if count, latest, merr := store.MigrationState(ctx, db.Pool()); merr == nil {
		slog.Info("ビルドとスキーマの状態",
			"version", Version, "commit", Commit, "build_date", BuildDate,
			"migrations_applied", count, "migrations_latest", latest)
	} else {
		slog.Warn("マイグレーション適用状況を取得できませんでした。"+
			"**このプロセスは migration を流しません**（cmd/api の RUN_MIGRATIONS が担当）",
			"error", merr)
	}

	// ─── NATS ─────────────────────────────────────────────────
	nc, err := nats.Connect(natsURL, append(natsstream.AuthOptions("detection"),
		nats.ReconnectWait(5*time.Second),
		nats.MaxReconnects(-1),
	)...)
	if err != nil {
		slog.Error("NATS接続に失敗しました", "error", err)
		os.Exit(1)
	}
	defer nc.Close()

	// ─── NATS JetStream streams ───────────────────────────────
	// ストリームを作るのは api だけ（deploy/nats/auth.conf。detection の資格には
	// $JS.API.STREAM.CREATE／UPDATE が無い）。ここでは在るのを待つ。
	awaitCtx, awaitCancel := context.WithTimeout(context.Background(), 10*time.Minute)
	err = natsstream.Await(awaitCtx, nc, 5*time.Second)
	awaitCancel()
	if err != nil {
		slog.Error("NATSストリームがそろいませんでした", "error", err)
		os.Exit(1)
	}

	// ─── Stores ───────────────────────────────────────────────
	alertStore := store.NewAlertStore(db)
	playbookStore := store.NewPlaybookStore(db)
	incidentStore := store.NewIncidentStore(db)
	pool := db.Pool()

	// Wrap alertStore with the adapter to satisfy detection interfaces
	storeAdp := newStoreAdapter(alertStore, pool)

	// ─── Notification ─────────────────────────────────────────
	dispatcher := notification.NewDispatcher(frontendURL)
	// 通知はアラートのテナントのチャンネルにだけ送る（migration 497）。
	dispatcher.TenantOf = store.NotificationTenantOf(pool)
	// アラートのルーティング（/admin/alert-routing）。一致したルールの送り先へ送り、
	// 一致しない・決められない・届かないときは既定の送り先へ送る（notification/routing.go）。
	// **api と detection の両方に渡す** —— 片方だけだと、アラートを作った経路で
	// 送り先が変わる。
	dispatcher.Router = notification.NewStoreRouter(store.NewAlertRoutingStore(pool))
	// **送信の結末を記録する先を必ず渡します。**
	//
	// `notification_history` に書く関数は前から在りましたが、呼ぶコードが
	// 無く、画面の通知履歴は送信の成否に関わらず永久に空でした。2026-09-06
	// に「通知が届いているか」を確かめようとして、サーバ側に手がかりが
	// 何も無いことが分かりました（成功は slog.Debug、失敗は slog.Warn）。
	//
	// **api と detection の両方に渡します。** 片方だけだと、経路によって
	// 残ったり残らなかったりする —— それは記録が無いのより質が悪い。
	dispatcher = dispatcher.WithHistory(notification.NewStoreHistoryRecorder(db))
	// **起動時に読めなかったら、黙って 0 件で続けない。**
	// 空一覧は「チャンネルが未設定」と同じ姿で、設定済みなのに
	// 通知が一切出ない状態を作る。
	channels, err := store.NewNotificationStore(db).ListChannels(ctx)
	if err != nil {
		slog.Warn("通知チャンネルを読み込めませんでした。**この起動では通知が出ません**", "error", err)
	}
	notifChannels := make([]notification.ChannelConfig, len(channels))
	for i, ch := range channels {
		notifChannels[i] = notification.ChannelConfig{
			ID:          ch.ID,
			Name:        ch.Name,
			Type:        ch.Type,
			Config:      ch.Config,
			Enabled:     ch.Enabled,
			MinSeverity: ch.MinSeverity,
			TenantID:    ch.TenantID,
		}
	}
	dispatcher.LoadChannels(notifChannels)

	// Subscribe to channel config changes so the dispatcher stays in sync
	// when notification channels are added/updated via the settings API.
	safego.Go("detection.settings-channels-subscriber", func() {
		sub, err := nc.Subscribe("settings.channels.updated", safego.Callback("detection.nats:settings.channels.updated", func(_ *nats.Msg) {
			chs, err := store.NewNotificationStore(db).ListChannels(ctx)
			if err != nil {
				// **読めなかったときに空一覧を読み込まないこと。**
				// `LoadChannels(空)` は「送信先が 1 つも無い」と同じ姿に
				// なり、以後すべての通知が「送信先がありません」で落ちる。
				// 古い一覧を保ったまま次の合図を待つほうが安全。
				slog.Warn("通知チャンネルの再読み込みに失敗しました。**古い一覧のまま続けます**", "error", err)
				return
			}
			updated := make([]notification.ChannelConfig, len(chs))
			for i, ch := range chs {
				updated[i] = notification.ChannelConfig{
					ID: ch.ID, Name: ch.Name, Type: ch.Type,
					Config: ch.Config, Enabled: ch.Enabled, MinSeverity: ch.MinSeverity,
					TenantID: ch.TenantID,
				}
			}
			dispatcher.LoadChannels(updated)
			slog.Info("通知チャンネル設定をリロードしました", "count", len(updated))
		}))
		if err != nil {
			slog.Warn("通知チャンネル更新購読に失敗しました", "error", err)
			return
		}
		<-ctx.Done()
		sub.Unsubscribe()
	})

	// ─── Agent Commander ──────────────────────────────────────
	commander := store.NewCommandStore(db, nc)

	// ─── 隔離のゲートキーパー ─────────────────────────────────
	// 隔離を実行できるのはこれだけ。安全弁（冷却期間・時間あたり上限・ドライラン）と
	// response_actions への記録はここに集約されている。ルールベース・プレイブック・
	// AI トリアージはいずれもこれを通る。
	//   AUTO_ISOLATE_COOLDOWN       同じ端末を再隔離するまでの最短間隔（既定 30m）
	//   AUTO_ISOLATE_HOURLY_BUDGET  1 時間あたりに隔離を許す台数（既定 3）
	//   AUTO_ISOLATE_DRY_RUN        true なら隔離せず記録だけ（段階的に有効化する用）
	isoCooldown := isolation.DefaultCooldown
	if v := os.Getenv("AUTO_ISOLATE_COOLDOWN"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			isoCooldown = d
		} else {
			slog.Warn("AUTO_ISOLATE_COOLDOWN の値が無効です。既定(30m)を使用します", "value", v)
		}
	}
	isoBudget := isolation.DefaultHourlyBudget
	if v := os.Getenv("AUTO_ISOLATE_HOURLY_BUDGET"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			isoBudget = n
		} else {
			slog.Warn("AUTO_ISOLATE_HOURLY_BUDGET の値が無効です。既定(3)を使用します", "value", v)
		}
	}
	isoDryRun := os.Getenv("AUTO_ISOLATE_DRY_RUN") == "true"
	if isoDryRun {
		slog.Warn("自動隔離はドライランです。隔離は実行されず、記録だけ残ります")
	}
	if !autoResponse {
		slog.Warn("AUTO_RESPONSE_ENABLED=false のため、無人経路からの隔離は行いません")
	}
	// 除外の判定は Gatekeeper に一本化する。以前はエンジン側にも同じ検査があり、
	// 「エンジンのほうが詳しい記録を残せる位置にある」と説明されていたが、これは
	// 事実に反していた。エンジンの検査は slog.Warn を出して return するだけで
	// response_actions には何も書かず、しかもエンジン側が先に効くため Gatekeeper の
	// 記録つきの検査に到達しなかった。結果として「除外された端末では、隔離条件を
	// 満たしたという事実が DB から復元できない」状態になっていた（2026-08-18 の
	// 棚卸しで検出。docs/results/live-20260818-auto-isolate-rule-inventory.md §4-1）。
	var autoIsolateExempt []string
	for _, h := range strings.Split(os.Getenv("AUTO_ISOLATE_EXEMPT"), ",") {
		if h = strings.TrimSpace(h); h != "" {
			autoIsolateExempt = append(autoIsolateExempt, h)
		}
	}
	if len(autoIsolateExempt) > 0 {
		slog.Info("自動隔離の除外対象を設定しました", "entries", len(autoIsolateExempt),
			"対象", autoIsolateExempt)
	}
	// ホスト名で指定できるようにするための解決手段。呼び出し側の記入に頼ると
	// 記入し忘れた経路だけ除外が効かなくなる。cmd/api には最初からあったが
	// こちらには無く、AUTO_ISOLATE_EXEMPT にホスト名を書いた場合、
	// server-detect 側の除外は AI トリアージ・プレイブック経路で効いていなかった。
	exemptAgentStore := store.NewAgentStore(db)
	exemptResolver := func(ctx context.Context, agentID string) string {
		if agentID == "" {
			return ""
		}
		a, err := exemptAgentStore.GetAgentByID(ctx, agentID)
		if err != nil || a == nil {
			return ""
		}
		return a.Hostname
	}
	// ★運用者のスイッチ（settings 表 ＝ 画面の「自動応答」）。配備の既定を
	// 切る方向にだけ効く。**detection 側も読む** —— 自動隔離を実際に起こすのは
	// こちらの engine で、api だけに繋ぐと画面のスイッチは半分しか効かない。
	autoRespSwitch := isolation.NewCachedSwitch(store.NewSettingsStore(db), 30*time.Second)
	gatekeeper := isolation.New(commander, store.NewResponseActionStore(db), isolation.Config{
		UnattendedEnabled: autoResponse,
		UnattendedSwitch:  autoRespSwitch,
		Cooldown:          isoCooldown,
		HourlyBudget:      isoBudget,
		DryRun:            isoDryRun,
		Exempt:            autoIsolateExempt,
		HostnameResolver:  exemptResolver,
	})

	// ─── AI Agent ─────────────────────────────────────────────
	var aiAgent *detection.AIAgent
	if aiEnabled && claudeAPIKey != "" {
		aiAgent = detection.NewAIAgent(claudeAPIKey, storeAdp, commander, gatekeeper)
		aiAgent.SetModel(claudeModel)
		// ★外部送信の同意（/admin/license の「AI 外部送信」）。このプロセスは api と
		// 別なので、api が持つライセンスのキャッシュは見えない。DB を 30 秒ごとに
		// 読み直す口を渡す（取り消しは最長 30 秒で届く）。同意が無い間は送らず、
		// edr_ai_external_withheld_total{path="detection_ai"} に数える。
		aiAgent.SetConsent(aiconsent.ForPool(pool).Allowed)
		slog.Info("Claude AIエージェントを有効化しました（送るのは AI 外部送信の同意があるときだけ）", "model", claudeModel)
	} else if aiEnabled {
		slog.Warn("CLAUDE_API_KEYが設定されていないため、AI分析は無効です")
	}

	// ─── Rule Engine ──────────────────────────────────────────
	ruleStore := store.NewRuleStore(db)
	ruleEngine := detectionrules.NewRuleEngine()
	// The OS-scoping gate is on by default (a Windows/Linux/MacOS-only rule is not
	// evaluated against another OS's telemetry). EDR_RULE_PLATFORM_GATE=0 disables
	// it as an escape hatch if a mislabeled platform ever suppresses a detection.
	if v := os.Getenv("EDR_RULE_PLATFORM_GATE"); v == "0" || strings.EqualFold(v, "false") {
		ruleEngine.SetPlatformGate(false)
		slog.Warn("ルールのプラットフォーム・ゲートを無効化しました (EDR_RULE_PLATFORM_GATE)")
	}

	// Who evaluates the `rules` table's Sigma rules.
	//
	// Since P4-6 the api server's AlertPipeline loads that table too, so leaving it
	// on here means BOTH processes evaluate every DB Sigma rule and one event
	// becomes two alert rows. Dedup merges them but does not delete them.
	//
	// The switch is EDR_SIGMA_DB_RULES, the SAME variable the api reads, with the
	// opposite sense — so the two processes cannot both own the rules and cannot
	// both skip them. Unset (the default) means the api owns them, because this
	// service's JetStream consumer lags chronically and a late alert is worse than
	// a prompt one elsewhere. Setting it to 0 sheds the load from the api and hands
	// ownership back here.
	//
	// Evidence for the default: internal/detection's
	// TestMigrationSigmaFieldSupportInAPIEvaluator (the api resolves every field
	// the DB rules select on, bar three that are dead in both engines) and
	// TestBothEnginesAgreeOnDBRules (215 of 242 rules driven through both engines
	// with events built from their own selectors — no disagreements).
	dbSigmaHere := false
	if v := os.Getenv("EDR_SIGMA_DB_RULES"); v == "0" || strings.EqualFold(v, "false") ||
		strings.EqualFold(v, "no") || strings.EqualFold(v, "off") {
		dbSigmaHere = true
	}
	ruleEngine.SetDBSigmaEvaluation(dbSigmaHere)
	if dbSigmaHere {
		slog.Warn("DB Sigma ルールを本サービスが評価します (EDR_SIGMA_DB_RULES=0) — " +
			"api 側は読み込みません")
	} else {
		slog.Info("DB Sigma ルールは api サーバ (AlertPipeline) が評価します — " +
			"本サービスはスキップします (二重評価の回避)")
	}

	dbRules, err := ruleStore.ListEnabled(ctx)
	if err != nil {
		slog.Warn("ルールの読み込みに失敗しました", "error", err)
	} else {
		detRules := make([]*detectionrules.DetectionRule, len(dbRules))
		for i, r := range dbRules {
			detRules[i] = &detectionrules.DetectionRule{
				ID:          r.ID,
				Name:        r.Name,
				Type:        r.Type,
				Platform:    r.Platform,
				Severity:    r.Severity,
				Content:     r.Content,
				Enabled:     r.Enabled,
				AutoIsolate: r.AutoIsolate,
				AutoKill:    r.AutoKill,
				MITRETags:   r.MITRETags,
				TenantID:    derefString(r.TenantID),
			}
		}
		ruleEngine.LoadRules(detRules)
		metrics.RulesLoaded.Store(int64(len(detRules)))
		slog.Info("検知ルールを読み込みました", "count", len(detRules))
	}

	// ─── Rule Reloader ────────────────────────────────────────
	// Reload rules when the API publishes "rules.invalidate" (instant),
	// and also poll every 5 minutes as a safety net.
	safego.Loop("startRuleReloader", func() { startRuleReloader(ctx, nc, ruleStore, ruleEngine) })

	// ─── IOC Matcher ──────────────────────────────────────────
	iocMatcher := detection.NewIOCMatcher(storeAdp)
	// テナントの IOC（段階 1）は、端末のテナントのイベントにだけ当てる。
	// 端末→テナントの引き手（控え 5 分）。IOC とルール（段階 1・2）で共有する。
	tenantResolver := detection.NewCachedTenantResolver(
		func(ctx context.Context, agentID string) (string, error) {
			return store.LookupAgentTenant(ctx, pool, agentID)
		}, 5*time.Minute)
	iocMatcher.SetTenantResolver(tenantResolver)
	iocMatcher.Start(ctx)
	// Reload IOC cache when ioc.invalidate is published (e.g. after IOC add/delete via API)
	safego.Go("detection.ioc-invalidate-subscriber", func() {
		sub, err := nc.Subscribe("ioc.invalidate", safego.Callback("detection.nats:ioc.invalidate", func(_ *nats.Msg) {
			iocMatcher.RefreshNow(ctx)
			slog.Info("IOCキャッシュをリフレッシュしました (NATS シグナル)")
		}))
		if err != nil {
			slog.Warn("ioc.invalidate購読に失敗しました", "error", err)
			return
		}
		<-ctx.Done()
		sub.Unsubscribe()
	})
	slog.Info("IOCマッチャーを起動しました", "cached", iocMatcher.CacheSize())

	// ─── Suppression Matcher ───────────────────────────────────
	suppressionMatcher := detection.NewSuppressionMatcher(storeAdp)
	suppressionMatcher.Start(ctx)
	// Reload suppression cache when suppressions.invalidate is published
	safego.Go("detection.suppressions-invalidate-subscriber", func() {
		sub, err := nc.Subscribe("suppressions.invalidate", safego.Callback("detection.nats:suppressions.invalidate", func(_ *nats.Msg) {
			suppressionMatcher.RefreshNow(ctx)
			slog.Info("抑制ルールキャッシュをリフレッシュしました (NATS シグナル)")
		}))
		if err != nil {
			slog.Warn("suppressions.invalidate購読に失敗しました", "error", err)
			return
		}
		<-ctx.Done()
		sub.Unsubscribe()
	})
	slog.Info("抑制マッチャーを起動しました", "rules", suppressionMatcher.Count())

	// ─── Detection Engine ─────────────────────────────────────
	autoIsolateThreshold := 9
	if v := os.Getenv("AUTO_ISOLATE_MIN_SEVERITY"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= 10 {
			autoIsolateThreshold = n
		} else {
			slog.Warn("AUTO_ISOLATE_MIN_SEVERITY の値が無効です。デフォルト(9)を使用します", "value", v)
		}
	}

	// Hosts that must never be auto-isolated. Isolation cuts every connection except
	// the EDR server, so isolating the box that RUNS the platform (or an operator's
	// jump host) is an outage plus a lockout that needs out-of-band access to undo.
	// Detection and alerting on these hosts are unaffected — only the response is.
	//
	// これは gatekeeper の安全弁（冷却期間・時間あたり上限・ドライラン、上部参照）とは
	// 別の軸である。安全弁は「隔離の総量」を抑えるが、こちらは「この端末は何があっても
	// 隔離しない」を表す。総量の上限に余裕があっても除外対象は隔離されない。
	// autoIsolateExempt は gatekeeper の構築時に読み込み済み（上部参照）。

	engineConfig := detection.EngineConfig{
		AutoResponseEnabled:          autoResponse,
		AIAnalysisMinSeverity:        5,
		AIAnalysisMinAnomalyScore:    0.6,
		AIAnalysisConcurrency:        5,
		AutoIsolateSeverityThreshold: autoIsolateThreshold,
		GeoIPEnrichEnabled:           getEnv("GEOIP_ENRICH_ENABLED", "false") == "true",
		UEBAAnomalyThreshold:         getEnvFloat("UEBA_ANOMALY_THRESHOLD", 0),
	}

	// ─── Playbook Runner ──────────────────────────────────────
	playbookRunner := detection.NewPlaybookRunner(playbookStore, incidentStore, alertStore, gatekeeper, dispatcher)

	engine, err := detection.NewEngine(nc, storeAdp, aiAgent, gatekeeper, ruleEngine, dispatcher, playbookRunner, iocMatcher, suppressionMatcher, engineConfig)
	if err != nil {
		slog.Error("検知エンジンの初期化に失敗しました", "error", err)
		os.Exit(1)
	}
	engine.SetSuppressionHitCounter(store.NewSuppressionStore(db))
	// テナントのルール（段階 2）は端末のテナントにだけ当てる。
	engine.SetTenantResolver(tenantResolver)
	// 自分の封じ込め操作が端末のファイアウォールを変え、それをファイアウォール改変の
	// ルールが検知する自己検知ループを止める。detection/self_remediation_suppression.go
	engine.SetSelfRemediationSuppressor(detection.NewSelfRemediationSuppressor(store.NewResponseActionStore(db)))
	behavioralEngine := ml.NewBehavioralEngine()
	// UEBA の行動リスクは時間で減衰する。半減期は「スコアがいつの振る舞いの
	// 話か」を決める唯一のつまみなので、環境変数で動かせるようにしておく
	// (既定 24h)。0 以下は SetHalfLife 側で無視され既定のままになる。
	if hl := getEnvFloat("UEBA_RISK_HALF_LIFE_HOURS", 0); hl > 0 {
		behavioralEngine.UEBA.SetHalfLife(time.Duration(hl * float64(time.Hour)))
	}
	slog.Info("UEBA 行動リスクの半減期", "half_life", behavioralEngine.UEBA.HalfLife())
	engine.SetBehavioralEngine(behavioralEngine)

	// **再起動でプロファイルが消えるのを、直近アラートの流し直しで埋める。**
	// プロファイルはメモリ上にしかないので、デプロイのたびにボードが 0 から
	// 積み直しになる。派生状態を別表に持たせず alerts から作り直すのは、正を
	// 1 つに保つため（detection は 2 レプリカあり、同じ行を互いに上書きする）。
	// 詳細は internal/detection/ueba_warmup.go の冒頭。
	//
	// 失敗しても起動は続ける —— 温まっていない状態は「値が低い」であって、
	// 検知が止まるわけではない。ただし黙って続けない。
	warmUpUEBA(ctx, alertStore, behavioralEngine)

	// Per-agent behavioral baseline (live unknown-process detection). Build
	// in-memory baselines for active agents on start + every 6h so the engine can
	// flag processes never seen in an agent's own history. Gated by
	// EDR_BASELINE_ALERTS (default on); independent of the API server's rebuilder.
	baselineEngine := behavioral.NewEngine(pool)
	baselineCfgStore := store.NewBehavioralBaselineStore(pool)
	safego.Loop("detection.baseline-builder", func() {
		build := func(ctx context.Context) {
			started := time.Now()
			// 画面で保存された設定を毎周回読み直します。**この 1 行が無かった
			// ので、学習期間・信頼度閾値・感度・自動アラートの 4 つとも、
			// 保存はできるのに検知には一切届いていませんでした。**
			if cfg, err := baselineCfgStore.GetConfig(ctx); err != nil {
				// 既定値で作り直すと、運用担当が選んでいない学習期間の
				// ベースラインが土台になります。次の周回でやり直せます。
				tick.Fail(ctx, err, "ベースライン構築: 設定を読めないため今回は作り直しません")
				return
			} else {
				baselineEngine.SetConfig(*cfg)
			}

			rows, err := pool.Query(ctx, `SELECT id::text FROM agents WHERE last_seen >= NOW() - INTERVAL '7 days' OR status = 'online'`)
			if err != nil {
				// **1つもベースラインを作れていません。** 未知プロセスの
				// 検知は、古いベースラインか空のまま動き続けます。
				tick.Fail(ctx, err, "ベースライン構築: エージェント一覧を取得できませんでした")
				return
			}
			var ids []string
			for rows.Next() {
				var id string
				if rows.Scan(&id) == nil {
					ids = append(ids, id)
				}
			}
			rowsErr := rows.Err()
			rows.Close()
			if rowsErr != nil {
				// pgx は Scan が失敗した時点で結果セットを終えるので、
				// **ここまでに読めた端末しかベースラインを作りません。**
				tick.Fail(ctx, rowsErr, "ベースライン構築: エージェント一覧を読み切れませんでした",
					"read", len(ids))
			}
			built := 0
			for _, id := range ids {
				// 0 を渡して、Engine が持っている設定の学習期間を使わせます。
				// 14 を書き込むと、画面で 7 日や 90 日を選んでも効きません。
				if _, err := baselineEngine.BuildBaseline(ctx, id, 0); err != nil {
					tick.Fail(ctx, err, "ベースラインを構築できませんでした", "agent_id", id)
					continue
				}
				built++
			}
			slog.Info("行動ベースライン構築完了", "agents", len(ids), "built", built,
				"elapsed", time.Since(started).Round(time.Second).String())
		}
		// ベースラインはこのプロセスのメモリにだけある。最初の構築が終わるまで、
		// 未知プロセスの検知は 1 件も判定しない（2026-11-06 の検証 EC2 で、
		// 起動から 7 分 39 秒）。api が保存した直近のベースラインから種をまいて、
		// その間も判定する（behavioral/seed.go）。種の無い端末だけが止まる。
		// **設定を読めなければ種をまかない。** 既定値（自動アラート有効・信頼度 85%）で
		// 判定を始めると、自動アラートを切った・しきい値を上げた運用者の設定に反して
		// 鳴る。構築側（build）も設定を読めなければ作り直さない。
		if cfg, err := baselineCfgStore.GetConfig(ctx); err != nil {
			slog.Warn("行動ベースラインの設定を読めないため、保存済みのベースラインから判定を始めません。構築が終わるまで、未知プロセスの検知は止まります", "error", err)
		} else {
			baselineEngine.SetConfig(*cfg)
			if seeded, skipped, err := baselineEngine.SeedFromStored(ctx, 24*time.Hour); err != nil {
				slog.Warn("保存済みの行動ベースラインを読めませんでした。構築が終わるまで、未知プロセスの検知は止まります（完了は INFO 行動ベースライン構築完了、進み具合は edr_behavioral_baseline_agents）", "error", err)
			} else {
				slog.Info("保存済みの行動ベースラインから判定を始めます。種の無い端末は、構築が終わるまで未知プロセスの検知が止まります（進み具合は edr_behavioral_baseline_agents）",
					"seeded", seeded, "skipped", skipped)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(45 * time.Second):
		}
		tick.Run(ctx, "behavioral_baseline_builder", build)
		t := time.NewTicker(6 * time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				tick.Run(ctx, "behavioral_baseline_builder", build)
			}
		}
	})
	baselineEnabled := os.Getenv("EDR_BASELINE_ALERTS") != "0"
	engine.SetBaselineEngine(baselineEngine, baselineEnabled)
	slog.Info("行動ベースライン検知を設定しました", "enabled", baselineEnabled)
	slog.Info("行動分析エンジン(チェーン検知)起動済み")

	// SIEM 転送の結線（Free 版は siem_noncore.go を no-op に差し替える）
	wireSIEMForwarder(ctx, db, nc, engine)

	// ─── ML Anomaly Detector ──────────────────────────────────
	anomalyDetector := detection.NewAnomalyDetector(pool, storeAdp)
	safego.Loop("anomalyDetector.Run", func() { anomalyDetector.Run(ctx) })
	slog.Info("ML異常検知エンジンを起動しました")

	// ─── Risk Score Auto-Action Monitor ───────────────────────
	riskMonitor := detection.NewRiskActionMonitor(pool, storeAdp).WithNotifier(dispatcher)
	safego.Loop("riskMonitor.Run", func() { riskMonitor.Run(ctx) })
	slog.Info("リスクスコア自動アクションモニターを起動しました")

	// ─── Heartbeat Monitor ────────────────────────────────────
	// **ここでは動かしません**（台帳 P4-21、2026-12-16）。ハートビート監視は
	// api（internal/scheduler/heartbeat_monitor.go）の 1 本に統合しました。
	// こちらの監視は status を書き換えずにアラートだけを作り、api 側と題名の
	// 一致で重複を避けていたので、先に鳴らすと api が端末を offline にしない
	// 穴がありました（2026-12-11 に実測、#2438）。

	// ─── Alert Correlation Engine ─────────────────────────────
	storeAdp.setIncidentStore(incidentStore)
	corrThreshold := getEnvInt("CORRELATION_THRESHOLD", 3)
	corrWindowMin := getEnvInt("CORRELATION_WINDOW_MINUTES", 60)
	corrWindow := time.Duration(corrWindowMin) * time.Minute
	// caseMaxAge は「どこまで同じ事案として束ねるか」で、window（どのアラートを
	// 1 つの活動と見るか）とは別の軸。既定 7 日の理由は defaultCaseMaxAge に。
	corrCaseMaxAgeDays := getEnvInt("CORRELATION_CASE_MAX_AGE_DAYS", 7)
	correlationEngine := detection.NewCorrelationEngineWithConfig(pool, storeAdp, corrThreshold, corrWindow)
	correlationEngine.SetCaseMaxAge(time.Duration(corrCaseMaxAgeDays) * 24 * time.Hour)
	safego.Loop("correlationEngine.Run", func() { correlationEngine.Run(ctx) })
	slog.Info("アラート相関エンジンを起動しました",
		"threshold", corrThreshold,
		"window_minutes", corrWindowMin,
		// **設定値をログに出します。** 「窓を跨ぐと別件になる」のが
		// 1 端末 226 件の原因だったので、どの値で動いているかを
		// 後から読めることが要ります。
		"case_max_age_days", corrCaseMaxAgeDays,
	)

	// Retroactive rule hunter: re-evaluate recent process history against rules
	// enabled AFTER those events happened, so a newly-added detection catches
	// attacks that predate it. Advances a watermark over rule-creation time.
	safego.Loop("scheduler.RetroRuleHunter", func() {
		scheduler.NewRetroRuleHunter(pool, ruleEngine, 24, time.Hour).WithNotifier(dispatcher).Run(ctx)
	})
	slog.Info("レトロルールハンターを起動しました", "lookback_hours", 24)

	// ─── Insider-Threat & Network-Anomaly Detectors (batch) ───
	// Real detectors that were implemented but never started. The insider-threat
	// detector guards on audit_logs existing (migration 270 adds alerts.source).
	// The network-anomaly detector is gone: it read network_connections, which
	// nothing writes (debt P3-7).
	wireNoncoreDetectors(ctx, pool, nc)
	slog.Info("インサイダー脅威検知スケジューラーを起動しました")

	// Graceful shutdown
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	safego.Go("detection.signal-handler", func() {
		<-sigCh
		slog.Info("シャットダウン中...")
		cancel()
	})

	slog.Info("検知エンジンを起動中",
		"auto_response", autoResponse,
		"ai_enabled", aiEnabled,
	)

	// Start metrics HTTP server on :8081
	metricsPort := getEnv("METRICS_PORT", "8081")
	go func() {
		mux := http.NewServeMux()
		mux.HandleFunc("/metrics", metrics.Handler())
		// Liveness (process alive) vs readiness (DB + NATS reachable). /health stays
		// a liveness alias for backward compatibility with existing healthchecks.
		mux.HandleFunc("/health", health.LivenessHandler())
		mux.HandleFunc("/healthz", health.LivenessHandler())
		mux.HandleFunc("/readyz", health.ReadinessHandler(pool, nc))

		// pprof — ENABLE_PPROF=true のときだけ。api と同じ規約
		// (internal/api/router.go)。
		//
		// **無いと、この プロセスの CPU を誰も説明できません。** 2026-09-10、
		// 検証EC2 で detection が 2 本とも 100% CPU を 14 時間続けました。
		// 原因を突き止めようとした 2 セッションが、それぞれ別の仮説を立てて
		// それぞれ実測で否定しています:
		//
		//	ml/process_chain.go の evictStale が O(n) 全走査  → 264件/分・安定。説明にならない
		//	logsource インデックスが効かず 2,333 件を無差別評価 → 2,297 件は即 return。走っていない
		//	同じ箱の Go ビルドとの CPU 競合                    → ビルド終了後も 100% のまま
		//
		// **3 つとも筋は通りましたが、3 つとも外れました。** 推測を重ねるのを
		// やめるには profile が要ります。api には既にあり、ここに無いのは
		// 欠落です。
		//
		// 既定は off です。プロファイル取得は CPU を食い、goroutine ダンプは
		// 内部構造を晒すので、常時開けるものではありません。
		if os.Getenv("ENABLE_PPROF") == "true" {
			mux.HandleFunc("/debug/pprof/", nethttppprof.Index)
			mux.HandleFunc("/debug/pprof/cmdline", nethttppprof.Cmdline)
			mux.HandleFunc("/debug/pprof/profile", nethttppprof.Profile)
			mux.HandleFunc("/debug/pprof/symbol", nethttppprof.Symbol)
			mux.HandleFunc("/debug/pprof/trace", nethttppprof.Trace)
			slog.Warn("pprof を有効にしました(ENABLE_PPROF=true)。調査が終わったら外してください",
				"port", metricsPort)
		}
		// ListenAndServe のままだと読み取りに時間制限が無く、ヘッダを少しずつ
		// 送り続けるだけで接続を占有できる (Slowloris)。監視用の口なので外から
		// 見えないことが多いが、見えたときに落とせるのはこの1台だけではない
		// —— メトリクスが取れなくなると、他の異常も見えなくなる。
		srv := &http.Server{
			Addr:              ":" + metricsPort,
			Handler:           mux,
			ReadHeaderTimeout: 10 * time.Second,
		}
		// ctx が終わったら排水する。**goroutine の中で ListenAndServe を
		// 呼びっぱなしにすると、本体が止まってもこの口だけ生き残る。**
		safego.Go("detection.metrics-shutdown", func() {
			<-ctx.Done()
			shutdownCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
			defer stop()
			_ = srv.Shutdown(shutdownCtx)
		})
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Warn("メトリクスサーバーエラー", "error", err)
		}
	}()

	// Start detection engine (blocks)
	if err := engine.Start(ctx); err != nil && ctx.Err() == nil {
		slog.Error("検知エンジンエラー", "error", err)
		os.Exit(1)
	}

	slog.Info("検知エンジンを停止しました")
}

// startRuleReloader reloads detection rules from DB both on NATS signal
// and on a periodic 5-minute poll, so in-flight rule edits take effect quickly.
func startRuleReloader(
	ctx context.Context,
	nc *nats.Conn,
	ruleStore *store.RuleStore,
	engine *detectionrules.RuleEngine,
) {
	reload := func(reason string) {
		dbRules, err := ruleStore.ListEnabled(ctx)
		if err != nil {
			slog.Warn("ルールのリロードに失敗しました", "reason", reason, "error", err)
			return
		}
		detRules := make([]*detectionrules.DetectionRule, len(dbRules))
		for i, r := range dbRules {
			detRules[i] = &detectionrules.DetectionRule{
				ID:          r.ID,
				Name:        r.Name,
				Type:        r.Type,
				Platform:    r.Platform,
				Severity:    r.Severity,
				Content:     r.Content,
				Enabled:     r.Enabled,
				AutoIsolate: r.AutoIsolate,
				AutoKill:    r.AutoKill,
				MITRETags:   r.MITRETags,
				TenantID:    derefString(r.TenantID),
			}
		}
		engine.LoadRules(detRules)
		slog.Info("検知ルールをリロードしました", "reason", reason, "count", len(detRules))
	}

	// Subscribe to invalidation signal from the API server
	invalidateCh := make(chan struct{}, 1)
	sub, err := nc.Subscribe("rules.invalidate", safego.Callback("detection.nats:rules.invalidate", func(_ *nats.Msg) {
		select {
		case invalidateCh <- struct{}{}:
		default: // already pending
		}
	}))
	if err != nil {
		slog.Warn("rules.invalidate購読に失敗しました (ポーリングのみ)", "error", err)
	} else {
		defer sub.Unsubscribe()
	}

	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-invalidateCh:
			reload("rules.invalidate")
		case <-ticker.C:
			tick.Run(ctx, "detection_rule_reload", func(context.Context) { reload("periodic") })
		}
	}
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		slog.Warn("環境変数が不正な整数値です。デフォルトを使用します", "key", key, "value", v, "default", fallback)
		return fallback
	}
	return n
}

// getEnvFloat reads a non-negative float env var (e.g. UEBA_ANOMALY_THRESHOLD, a
// 0-100 risk score), returning fallback when unset or invalid.
func getEnvFloat(key string, fallback float64) float64 {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || f < 0 {
		slog.Warn("環境変数が不正な数値です。デフォルトを使用します", "key", key, "value", v, "default", fallback)
		return fallback
	}
	return f
}

// warmUpUEBA rebuilds the in-memory UEBA profiles from recent alerts.
//
// 表を足さずに alerts から作り直す理由は internal/detection/ueba_warmup.go の
// 冒頭に書いてあります。ここは「読んで、流して、結果を言う」だけです。
//
// **温まらなかったことは黙りません。** 温まっていないと直近数時間の
// ボードが実際より低く出ますが、外形は正常（値が出ている）なので、
// 言わないと気づけません。
func warmUpUEBA(ctx context.Context, alerts *store.AlertStore, be *ml.BehavioralEngine) {
	if alerts == nil || be == nil || be.UEBA == nil {
		return
	}
	window := detection.UEBAWarmUpWindow(be.UEBA.HalfLife())
	since := time.Now().Add(-window)

	rows, err := alerts.UEBAWarmUpRows(ctx, since)
	if err != nil {
		slog.Error("UEBA プロファイルを作り直せませんでした。"+
			"直近のボードは実際より低く出ます", "error", err, "window", window)
		return
	}

	warm := make([]detection.UEBAWarmUpRow, 0, len(rows))
	for _, r := range rows {
		warm = append(warm, detection.UEBAWarmUpRow{
			AgentID:   r.AgentID,
			Title:     r.Title,
			MITRETech: r.MITRETech,
			CreatedAt: r.CreatedAt,
		})
	}
	n := detection.WarmUpUEBAProfiles(be.UEBA, warm)
	slog.Info("UEBA プロファイルを直近アラートから作り直しました",
		"alerts", n, "window", window, "since", since.UTC().Format(time.RFC3339))
}

// derefString は nil を "" にする（rules.tenant_id の NULL ＝ 全テナント共有）。
func derefString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
