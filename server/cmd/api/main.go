// EDR Platform - REST API Server
package main

import (
	"context"
	"encoding/base64"
	"fmt"
	tenantcrypto "github.com/edr-platform/server/internal/crypto"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/edr-platform/server/internal/agentdist"
	"github.com/edr-platform/server/internal/api"
	"github.com/edr-platform/server/internal/api/handlers"
	"github.com/edr-platform/server/internal/auth"
	"github.com/edr-platform/server/internal/behavioral"
	"github.com/edr-platform/server/internal/cache"
	"github.com/edr-platform/server/internal/cert"
	edrconfig "github.com/edr-platform/server/internal/config"
	"github.com/edr-platform/server/internal/correlation"
	"github.com/edr-platform/server/internal/dedup"
	"github.com/edr-platform/server/internal/detection"
	"github.com/edr-platform/server/internal/email"
	"github.com/edr-platform/server/internal/graceful"
	"github.com/edr-platform/server/internal/isolation"
	"github.com/edr-platform/server/internal/license"
	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/ml"
	"github.com/edr-platform/server/internal/natsstream"
	"github.com/edr-platform/server/internal/notification"
	"github.com/edr-platform/server/internal/remediation"
	"github.com/edr-platform/server/internal/rulefanout"
	"github.com/edr-platform/server/internal/rulepack"
	"github.com/edr-platform/server/internal/safego"
	"github.com/edr-platform/server/internal/scheduler"
	"github.com/edr-platform/server/internal/store"
	"github.com/edr-platform/server/internal/telemetry"
	"github.com/edr-platform/server/internal/tick"
	"github.com/edr-platform/server/internal/wsbus"
	"github.com/nats-io/nats.go"
)

// Version, BuildDate, and Commit are injected at build time via:
//
//	-ldflags "-X main.Version=1.0.0 -X main.BuildDate=2026-04-13 -X main.Commit=abc1234"
var (
	Version   = "dev"
	BuildDate = "unknown"
	Commit    = "unknown"
)

// 周期は `Register` と `NewTicker` の両方がこの 1 つを使います。
const sessionCleanupInterval = 6 * time.Hour

func main() {
	// k8s / helm の migrate Job と initContainer が使う（migrate_cmd.go）。
	if name := subcommand(os.Args); name != "" {
		os.Exit(runSubcommand(name))
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// finalFlush は、ctx が切れたあとに後片付け（終了時の保存）をする背景の
	// 仕事。main は DB を閉じる前にこれを待つ（graceful.ServeUntilDrained）。
	var finalFlush sync.WaitGroup

	// このプロセスの ctx は、**背景の仕事だけ**が使います。検知・相関・
	// 保持削除・集計・通知はテナントを跨ぐので、全テナントを名乗ります。
	//
	// **HTTP の要求はここを継ぎません。** gin は `http.ListenAndServe` を
	// BaseContext 無しで呼ぶので、要求ごとの ctx は `context.Background()`
	// から生えます。認証前の経路に全テナントが要るぶんは、router 側で
	// 経路ごとに張ります（internal/api/system_access_ledger_test.go が
	// その一覧を留めます）。
	//
	// 名乗らないと、抜け道を落としたあと**背景の仕事が全部 0 行**に
	// なります。いまは抜け道が残っているので挙動は変わりません。
	ctx = store.WithSystemAccess(ctx)

	// ─── OpenTelemetry Tracing ────────────────────────────────
	shutdown, err := telemetry.InitTracer(ctx, "edr-api")
	if err != nil {
		slog.Warn("トレーサーの初期化に失敗しました", "error", err)
	} else {
		defer shutdown(ctx)
	}

	// ─── Config from environment ──────────────────────────────
	dbURL := mustEnv("DATABASE_URL")
	natsURL := getEnv("NATS_URL", "nats://localhost:4222")
	apiPort := getEnv("API_PORT", "8080")

	// ─── Validate secrets ─────────────────────────────────────
	secretCfg, err := edrconfig.LoadAndValidate()
	if err != nil {
		slog.Error("設定の検証に失敗しました", "error", err)
		os.Exit(1)
	}
	jwtSecret := secretCfg.JWTSecret
	baseURL := getEnv("EDR_BASE_URL", "http://localhost")
	frontendURL := getEnv("FRONTEND_URL", baseURL)
	if strings.HasPrefix(baseURL, "http://") && !strings.Contains(baseURL, "localhost") && !strings.Contains(baseURL, "127.0.0.1") {
		slog.Warn("EDR_BASE_URL が HTTP を使用しています。本番環境では HTTPS を推奨します", "base_url", baseURL)
	}
	// Warn at startup if ADMIN_PASSWORD is missing — login will return 503 until it's set.
	if getEnv("ADMIN_PASSWORD", "") == "" {
		slog.Warn("ADMIN_PASSWORD 環境変数が設定されていません。管理者アカウントへのログインは ADMIN_PASSWORD が設定されるまで利用できません")
	}

	// ─── SSO stub safety guard ────────────────────────────────
	// EDR_SSO_STUB=true は SSO 認証を完全にバイパスしてデモ JWT を発行する開発専用
	// バックドア。本番での誤設定（デバッグ用設定の置き忘れ等）を防ぐため二重 opt-in を
	// 要求し、EDR_SSO_STUB だけが true で確認用変数が無い場合はフェイルクローズで起動を拒否する。
	if getEnv("EDR_SSO_STUB", "") == "true" && getEnv("EDR_SSO_STUB_CONFIRM_INSECURE", "") != "true" {
		slog.Error("EDR_SSO_STUB=true は SSO 認証をバイパスする開発専用バックドアです。" +
			"本番での誤設定を防ぐため起動を拒否しました。" +
			"開発環境で意図的に使う場合は EDR_SSO_STUB_CONFIRM_INSECURE=true も設定してください。" +
			"本番環境では EDR_SSO_STUB を削除してください")
		os.Exit(1)
	}
	claudeKey := getEnv("CLAUDE_API_KEY", "")
	anthropicKey := getEnv("ANTHROPIC_API_KEY", "")

	// ─── Database ─────────────────────────────────────────────
	// Runtime application connection. When APP_DATABASE_URL is set it should
	// point at the non-superuser edr_app role so PostgreSQL RLS actually
	// enforces multi-tenant isolation (migration 325 /
	// docs/security/マルチテナント分離ハードニング.md). When empty it falls back
	// to DATABASE_URL (the owner role), preserving current behavior.
	appDBURL := getEnv("APP_DATABASE_URL", dbURL)
	db, err := store.Connect(ctx, appDBURL)
	if err != nil {
		slog.Error("データベース接続に失敗しました", "error", err)
		os.Exit(1)
	}
	defer db.Close()
	slog.Info("データベースに接続しました")

	// **テナント分離が実際に効いているかを、起動時に確かめて出す。**
	//
	// 451/453/454/455 で方針は fail-closed になっているが、**スーパーユーザは
	// RLS を無条件で素通りする。** 既定配備の `edr` はスーパーユーザなので、
	// APP_DATABASE_URL を設定するまで方針は 1 行も効かない（台帳 P1-4 の「残」）。
	// これまで、そのことはログにも画面にも出ていなかった —— P1-9 と同じ形。
	// 接続プールの様子を Prometheus へ流す。2026-10-14 まで
	// edr_db_pool_* の 3 本は宣言だけで、運用文書が案内しているのに
	// 系列そのものが出ていなかった。
	store.StartPoolMetrics(ctx, db)

	if st := store.CheckTenantIsolation(ctx, db.Pool()); !st.Enforced() {
		slog.Warn("テナント分離が効いていません",
			"reason", st.Reason(), "role", st.Role,
			"bypasses_rls", st.BypassesRLS, "forced_tables", st.ForcedTables)
	} else {
		slog.Info("テナント分離が効いています",
			"role", st.Role, "forced_tables", st.ForcedTables)
	}

	// ─── Migrations ───────────────────────────────────────────
	// Migrations require owner/DDL privileges, so they ALWAYS run via
	// DATABASE_URL (the edr owner role) — never via the least-privilege
	// APP_DATABASE_URL runtime connection. When the two are identical
	// (APP_DATABASE_URL unset) we reuse the app pool to avoid a second connect.
	if getEnv("RUN_MIGRATIONS", "false") == "true" {
		migrationsDir := getEnv("MIGRATIONS_DIR", "migrations")
		if appDBURL == dbURL {
			if err := store.RunMigrations(ctx, db.Pool(), migrationsDir); err != nil {
				slog.Error("マイグレーションに失敗しました", "error", err)
				os.Exit(1)
			}
		} else {
			ownerDB, oerr := store.Connect(ctx, dbURL)
			if oerr != nil {
				slog.Error("マイグレーション用の所有者接続に失敗しました", "error", oerr)
				os.Exit(1)
			}
			merr := store.RunMigrations(ctx, ownerDB.Pool(), migrationsDir)
			ownerDB.Close()
			if merr != nil {
				slog.Error("マイグレーションに失敗しました", "error", merr)
				os.Exit(1)
			}
		}
	}

	// 取り込みサービス（migration 560）と検知エンジン（562）の専用 DB ロールに
	// パスワードを付け、共有ボリュームへ置く。所有者の接続が要るので migration の
	// 直後に行う。
	provisionServiceRoles(ctx, dbURL, appDBURL, db)

	// Say out loud, once, which build this is and how far the database schema has
	// been taken. A deployment ran for days on an image whose migrations stopped 20+
	// files short of the repository (2026-08-03) and nothing surfaced it: the API was
	// healthy, the version string was plausible, and the missing files were rule
	// definitions whose absence only shows up as detections that never fire. The
	// applied count comes from the database, so it cannot be faked by a stale build
	// context the way a version string can.
	if count, latest, merr := store.MigrationState(ctx, db.Pool()); merr == nil {
		slog.Info("ビルドとスキーマの状態",
			"version", Version, "commit", Commit, "build_date", BuildDate,
			"migrations_applied", count, "migrations_latest", latest)
	} else {
		slog.Warn("マイグレーション適用状況を取得できませんでした", "error", merr)
	}

	// Load detection content that ships outside the schema.
	//
	// The comment above describes a deployment whose missing migrations were
	// rule definitions, and whose absence showed up only as detections that
	// never fired. That is a symptom of shipping content as schema: the rules
	// can only move when the schema does, and a stale image is indistinguishable
	// from a healthy one. Packs separate the two — see internal/rulepack.
	//
	// Startup fails on a broken pack, matching how a failed migration is
	// treated. The loader is atomic, so nothing is half-applied and the previous
	// content survives; the risk being guarded against is the other one, an API
	// that comes up healthy with no detection content and says nothing. An
	// operator who just deployed a pack should learn it is malformed now.
	if packDir := os.Getenv("EDR_RULEPACK_DIR"); packDir != "" {
		// ★ **検知コンテンツの不備で API を落としてはいけない。**
		//
		// ここは以前 os.Exit(1) だった。実機で core パックを初めて読ませたとき、
		// DB に同名の未所有ルールが2件あった1ルールで LoadDir が失敗し、api が
		// 起動できずクラッシュループに入った——コンソールも API も全て止まる。
		//
		// パックは「あると検知が増える」ものであって、管理面の前提条件ではない。
		// 読めなければ組み込みルールで動く（公開版はパック無しで動く構成が既定）。
		// 失敗は残すが、それは**画面が見えている状態で**残す必要がある。
		res, lerr := rulepack.LoadDir(ctx, store.NewRuleStore(db), packDir)
		if lerr != nil {
			metrics.BackgroundFailed("rulepack_load", lerr,
				"ルールパックを読み込めませんでした（組み込みルールで続行します）", "dir", packDir)
		}
		slog.Info("ルールパックを読み込みました",
			"dir", packDir, "packs", res.Packs, "rules", res.Rules,
			"inserted", res.Inserted, "updated", res.Updated,
			"skipped", len(res.Skipped))
		for _, sk := range res.Skipped {
			// 取り込めなかったルールは1件ずつ残す。まとめて件数だけにすると、
			// 「どのルールが効いていないのか」が分からないまま運用が続く。
			metrics.BackgroundFailed("rulepack_rule_skipped", fmt.Errorf("%s", sk.Reason),
				"ルールパック: 取り込めなかったルール", "pack", sk.Pack, "rule", sk.Rule)
		}
	}

	// ─── Seed initial admin user ──────────────────────────────
	if adminPwd := getEnv("ADMIN_PASSWORD", ""); adminPwd != "" {
		if err := store.SeedAdminUser(ctx, db.Pool(), adminPwd); err != nil {
			slog.Warn("管理者ユーザーのシードに失敗しました", "error", err)
		}

		// ─── 管理者パスワードの復旧（明示的に頼まれたときだけ） ───
		//
		// SeedAdminUser は users が空のときしか動かないので、運用が始まった環境で
		// `.env` の ADMIN_PASSWORD を変えても DB のハッシュは変わりません。
		// 締め出されたときの唯一の復旧口なので、**やったこと・やらなかったことを
		// 必ずログに出します**（黙って何もしないと、効かない設定を疑えません）。
		if getEnv("ADMIN_PASSWORD_RESET", "") == "true" {
			n, err := store.ResetAdminPassword(ctx, db.Pool(), adminPwd)
			switch {
			case err != nil:
				slog.Error("ADMIN_PASSWORD_RESET=true ですが管理者パスワードを再設定できませんでした", "error", err)
			case n == 0:
				slog.Warn("ADMIN_PASSWORD_RESET=true ですが admin@example.com が見つからず、何も変更していません")
			default:
				slog.Warn("ADMIN_PASSWORD_RESET=true のため admin@example.com のパスワードを .env の値で上書きし、ロックを解除しました。復旧後は ADMIN_PASSWORD_RESET を外してください", "rows", n)
			}
		}
	}

	// ─── Seed E2E MFA test user (test/CI only) ────────────────
	// Gated by SEED_E2E_MFA_USER so production never creates this user.
	if getEnv("SEED_E2E_MFA_USER", "") == "true" {
		mfaPwd := getEnv("E2E_MFA_PASSWORD", "Password123!")
		if err := store.SeedTestMFAUser(ctx, db.Pool(), "mfa@example.com", mfaPwd); err != nil {
			slog.Warn("MFAテストユーザーのシードに失敗しました", "error", err)
		} else {
			slog.Info("E2E MFAテストユーザーをシードしました", "email", "mfa@example.com")
		}
	}

	// ─── NATS ─────────────────────────────────────────────────
	nc, err := nats.Connect(natsURL, append(natsstream.AuthOptions("api"),
		nats.ReconnectWait(5*time.Second),
		nats.MaxReconnects(-1),
		nats.DisconnectErrHandler(func(_ *nats.Conn, err error) {
			slog.Warn("NATS接続が切断されました", "error", err)
		}),
		nats.ReconnectHandler(func(_ *nats.Conn) {
			slog.Info("NATSに再接続しました")
		}),
	)...)
	if err != nil {
		slog.Error("NATS接続に失敗しました", "error", err)
		os.Exit(1)
	}
	defer nc.Close()
	slog.Info("NATSに接続しました")

	// ─── NATS JetStream streams ───────────────────────────────
	// **ストリームを作り・変えるのは api だけ**（deploy/nats/auth.conf）。
	// ingestion・detection は natsstream.Await で在るのを待つ。作れる資格は
	// RePublish で commands.> の deny を迂回できるので、2026-12-18（見直し A1）に
	// 両者から外した。失敗しても止めない（画面まで落とさない）。
	//
	// ★失敗したら背景で作れるまで再試行する。作れるのは api だけなので、ここで
	// 1 回で諦めると、クラスタのリーダー選出の途中などで一度落ちただけで、NATS が
	// 回復した後も誰もストリームを作らず、detection は api を手で再起動するまで
	// 再起動を繰り返す（PR #2546 の見直しの指摘。変更前は detection が再起動の
	// たびに作成を再試行していた）。
	if err := natsstream.Ensure(context.Background(), nc); err != nil {
		slog.Error("NATSストリームの作成/更新に失敗しました。背景で再試行します（detection と ingestion は待ちます）", "error", err)
		safego.Go("api.natsstream.ensureRetry", func() {
			for attempt := 2; ; attempt++ {
				time.Sleep(10 * time.Second)
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				err := natsstream.Ensure(ctx, nc)
				cancel()
				if err == nil {
					slog.Info("NATSストリームを作成/更新しました（再試行で成功）", "attempt", attempt)
					return
				}
				slog.Error("NATSストリームの作成/更新に失敗しました。再試行します", "attempt", attempt, "error", err)
			}
		})
	}

	// ─── 保管時暗号化 ─────────────────────────────────────────
	//
	// raw_event を AES-256-GCM でテナント鍵により暗号化します。テナント鍵は
	// tenant_encryption_keys（マイグレーション 029）に置き、TENANT_MASTER_KEY
	// でラップします。MDM の鍵とは分けています —— 守る対象が違うものを
	// 同じ鍵に載せる理由がありません。
	//
	// 未設定なら暗号化は無効です。**そのことを起動時に必ず言います。**
	// 以前は黙って平文に落ちていて、docs は「保管時暗号化」を事実として
	// 書いていました。設定し忘れと、そう決めたことの区別がつきませんでした。
	//
	// 鍵が設定されているのに使えない（base64 でない、長さが違う）ときは
	// 起動しません。暗号化するつもりで平文に落ちるのが、いちばん悪い形です。
	var tenantEncryptor *tenantcrypto.Encryptor
	if raw := os.Getenv("TENANT_MASTER_KEY"); raw != "" {
		masterKey, err := base64.StdEncoding.DecodeString(raw)
		if err != nil {
			slog.Error("TENANT_MASTER_KEY を base64 として読めません。"+
				"暗号化するつもりで平文に落ちるのを避けるため、起動しません", "error", err)
			os.Exit(1)
		}
		ks, err := tenantcrypto.NewDBKeyStore(db.Pool(), masterKey)
		if err != nil {
			slog.Error("テナント鍵ストアを作れません。起動しません", "error", err)
			os.Exit(1)
		}
		tenantEncryptor = tenantcrypto.NewEncryptor(ks)
		slog.Info("アラートの保管時暗号化を有効にしました (AES-256-GCM, テナント鍵)")
	} else {
		slog.Warn("TENANT_MASTER_KEY が未設定です。" +
			"アラートの raw_event は平文で保存されます")
	}

	// ─── Stores ───────────────────────────────────────────────
	alertStore := store.NewAlertStore(db).WithPublisher(nc).WithEncryptor(tenantEncryptor)
	agentStore := store.NewAgentStore(db)
	userStore := store.NewUserStore(db)
	auditStore := store.NewAuditStore(db)
	responseActionStore := store.NewResponseActionStore(db)
	commander := store.NewCommandStore(db, nc)

	// ─── 隔離のゲートキーパー ─────────────────────────────────
	// このプロセスで隔離を実行できるのはこれだけ（手動隔離・隔離アクション API・
	// 自動修復エンジン）。安全弁と response_actions への記録はここに集約されている。
	//
	// AUTO_RESPONSE_ENABLED は server-detect だけの設定ではない。自動修復エンジンは
	// この api プロセスにあり、以前はこのスイッチを一切見ずに隔離していた。
	// 2026-08-13 に、detection 側を AUTO_ISOLATE_DRY_RUN=true にした環境で
	// この経路が端末を実際に隔離している。両プロセスに同じ値を渡すこと。
	autoResponse := getEnv("AUTO_RESPONSE_ENABLED", "true") == "true"
	isoDryRun := getEnv("AUTO_ISOLATE_DRY_RUN", "") == "true"
	if !autoResponse {
		slog.Warn("AUTO_RESPONSE_ENABLED=false のため、無人経路からの隔離は行いません")
	}
	if isoDryRun {
		slog.Warn("自動隔離はドライランです。隔離は実行されず、記録だけ残ります")
	}
	// AUTO_ISOLATE_EXEMPT はこれまで detection にしか実装が無く、api 経由の
	// 隔離（プレイブック・自動修復・API 呼び出し）には安全弁が一つも無かった。
	// 環境変数だけが両方に配られていたので、外形上は効いているように見える。
	// 判定は isolation.IsExempt に一本化してある。
	var isoExempt []string
	for _, h := range strings.Split(os.Getenv("AUTO_ISOLATE_EXEMPT"), ",") {
		if h = strings.TrimSpace(h); h != "" {
			isoExempt = append(isoExempt, h)
		}
	}
	if len(isoExempt) > 0 {
		slog.Info("自動隔離の除外リストを読み込みました", "件数", len(isoExempt),
			"対象", isoExempt)
	}
	// ホスト名で指定できるようにするための解決手段。呼び出し側の記入に頼ると
	// 記入し忘れた経路だけ除外が効かなくなる。
	exemptResolver := func(ctx context.Context, agentID string) string {
		if agentID == "" {
			return ""
		}
		a, err := agentStore.GetAgentByID(ctx, agentID)
		if err != nil || a == nil {
			return ""
		}
		return a.Hostname
	}
	// ★運用者のスイッチ（settings 表 ＝ 画面の「自動応答」）。配備の既定を
	// 切る方向にだけ効く。書かれていたのに誰も読んでいなかった（P5-41）。
	autoRespSwitch := isolation.NewCachedSwitch(store.NewSettingsStore(db), 30*time.Second)
	gatekeeper := isolation.New(commander, responseActionStore, isolation.Config{
		UnattendedEnabled: autoResponse,
		UnattendedSwitch:  autoRespSwitch,
		DryRun:            isoDryRun,
		Exempt:            isoExempt,
		HostnameResolver:  exemptResolver,
	})
	quarantineStore := store.NewQuarantineStore(db)
	iocStore := store.NewIOCStore(db)
	suppressionStore := store.NewSuppressionStore(db)
	pool := db.Pool()

	// ─── Notification ─────────────────────────────────────────
	// **リンク先は利用者がブラウザで開く URL** —— `frontendURL` を渡す。
	// `baseURL` (EDR_BASE_URL) はエージェント向けのコールバック既定値も
	// 兼ねているため (LIVE_RESPONSE_CALLBACK_URL の fallback)、API の
	// アドレスが入っていることがある。そこを起点にすると通知の
	// 「詳細を見る」が API の /alerts/<id> を指して 404 になる。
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
	notifStore := store.NewNotificationStore(db)
	// **起動時に読めなかったら、黙って 0 件で続けない**（再読み込み側は
	// 既にそうしている）。空一覧は「チャンネルが未設定」と同じ姿で、
	// 設定済みなのに通知が一切出ない状態を作る。
	channels, chErr := notifStore.ListChannels(ctx)
	if chErr != nil {
		slog.Warn("通知チャンネルを読み込めませんでした。**この起動では通知が出ません**", "error", chErr)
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

	// 通知チャンネルの変更を取り込む。
	//
	// これが無いと、api プロセスの通知先は**起動時のまま固定**される。
	// 画面からチャンネルを足しても、api を再起動するまで送信先に入らない。
	// しかも送信先が 0 件でも Notify は静かに何もしないので、
	// 「設定したのに届かない、エラーも出ない」状態になる。
	// cmd/detection には同じ購読が元からあり、api 側だけ抜けていた。
	//
	// api は複数レプリカで動くので、自分が変更を publish した場合も
	// 含めて NATS 経由で揃える (変更を受けたレプリカだけが新しい設定を
	// 持つ状態を避ける)。
	safego.Go("api.settings-channels-subscriber", func() {
		sub, err := nc.Subscribe("settings.channels.updated", safego.Callback("api.nats:settings.channels.updated", func(_ *nats.Msg) {
			chs, err := notifStore.ListChannels(ctx)
			if err != nil {
				slog.Warn("通知チャンネルの再読み込みに失敗しました", "error", err)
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
			slog.Warn("通知チャンネル更新の購読に失敗しました", "error", err)
			return
		}
		<-ctx.Done()
		_ = sub.Unsubscribe()
	})

	// ─── WebSocket Hub ────────────────────────────────────────
	// SSE（/ws/alerts ほか）は接続者のテナントのイベントだけを流す。
	// イベントのテナントは webhook と同じ引き方（store.EventTenantOf）。
	wsHub := notification.NewWebSocketHub(nc, store.EventTenantOf(pool))
	// gorilla の /api/v1/ws（wsbus）も同じく絞る。new_alert は agent_id を載せる。
	wsbusTenant := store.EventTenantOf(pool)
	wsbus.Global().SetTenantResolver(func(ctx context.Context, payload []byte) string {
		return wsbusTenant(ctx, "wsbus", payload)
	})

	// Wrap alert store for the AIHandler's AlertQueryStore interface

	// ─── Auth security components ─────────────────────────────
	tokenBlocklist := auth.NewTokenBlocklist(pool)
	// **表から失効情報を読む。** 読まずに受け付け始めると、再起動前に
	// ログアウトしたトークンが通る。読めなかったことは残す ——
	// 黙って空のまま始まるのが元の壊れ方だった。
	if n, err := tokenBlocklist.LoadRevoked(ctx); err != nil {
		slog.Warn("失効情報を読み込めませんでした。再起動前のログアウトは効きません", "error", err)
	} else {
		slog.Info("失効情報を読み込みました", "count", n)
	}
	tokenBlocklist.StartCleanup()
	// **表を正として読み直し続ける。** 起動時にしか読まなかったので、
	// セッション管理の画面・管理者の強制ログアウト・他の replica のログアウトは、
	// このプロセスでは次の再起動まで 1 つも効いていなかった
	// （auth.TokenBlocklist の説明を参照）。
	tokenBlocklist.StartResync(ctx)
	userCache := auth.NewUserStatusCache(pool)

	// ─── 対応アクションの期限切れ監視 ─────────────────────────
	// エージェントへ送ったコマンドの結果が返らないと、行は dispatched のまま
	// 残り、UI では「実行中」に見え続ける。操作者が隔離は効いていると
	// 思い込むのを防ぐため、期限を過ぎた行を timeout に畳む。
	// RESPONSE_ACTION_TIMEOUT で調整可（既定 15m、下限 2m）。
	respTimeout := 15 * time.Minute
	if v := getEnv("RESPONSE_ACTION_TIMEOUT", ""); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			respTimeout = d
		} else {
			slog.Warn("RESPONSE_ACTION_TIMEOUT を解釈できませんでした。既定値を使います",
				"値", v, "既定", respTimeout)
		}
	}
	// フォレンジックのジョブも同じ見回りで畳む（結果の返らないジョブが pending の
	// まま残り続けていた）。メモリダンプは時間がかかるので期限は別。
	var fjTimeout time.Duration
	if v := getEnv("FORENSICS_JOB_TIMEOUT", ""); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			fjTimeout = d
		} else {
			slog.Warn("FORENSICS_JOB_TIMEOUT を解釈できませんでした。既定値を使います",
				"値", v, "既定", scheduler.DefaultForensicsJobTimeout)
		}
	}
	safego.Loop("scheduler.ResponseActionTimeoutWorker", func() {
		scheduler.NewResponseActionTimeoutWorker(responseActionStore, respTimeout).
			WithForensicsJobs(store.NewForensicsJobStore(db.Pool()), fjTimeout).
			Run(ctx)
	})

	// ─── Handlers ─────────────────────────────────────────────
	agentHandler := handlers.NewAgentHandler(agentStore, commander)
	agentHandler.ResponseActions = responseActionStore
	agentHandler.Isolator = gatekeeper
	agentHandler.Alerts = alertStore
	agentHandler.Quarantine = quarantineStore
	agentHandler.YARAMatches = store.NewYARAStore(pool)
	agentHandler.Pool = pool
	alertHandler := handlers.NewAlertHandler(alertStore, agentStore)
	alertHandler.Pool = pool
	eventHandler := handlers.NewEventHandler(pool)
	authHandler := handlers.NewAuthHandler(jwtSecret, userStore)
	// login_failed の監査行（insider_threat_detector の総当たり検知が読む）
	authHandler.Audit = auditStore
	authHandler.Blocklist = tokenBlocklist
	authHandler.UserCache = userCache
	settingsHandler := handlers.NewSettingsHandler(pool, dispatcher)
	settingsHandler.Publisher = nc // signal detection engine on channel config changes
	settingsHandler.Enrollment = agentStore
	usersHandler := handlers.NewUsersHandler(userStore)
	// role_change の監査行（insider_threat_detector の権限昇格検知が読む）
	usersHandler.Audit = auditStore
	usersHandler.UserCache = userCache
	usersHandler.IssueToken = authHandler.IssueToken
	usersHandler.PlatformTenantID = api.PlatformTenantID()

	// ─── Agent Auto-Update ────────────────────────────────────
	//
	// **設定しないと効かない安全装置は、設定し忘れと区別がつきません。**
	//
	// ここは以前 `getEnv("AGENT_LATEST_VERSION", "")` だけでした。空のとき
	// `resolveUpdate` は先頭で `latestVersion == ""` を見て、**全エージェントに
	// 無条件で `{"up_to_date": true}` を返します。** エラーではないので、
	//
	//	エージェント  毎回 update-check を叩く（正常）
	//	サーバ        HTTP 200 で応答する（正常）
	//	中身          「最新です」
	//	ログ          何も出ない（更新がある時だけ出る）
	//
	// となり、**エージェントは何もせず正常終了します。** 検証EC2 では
	// Windows が 0.1.0、Linux が main-052c31cd のまま止まっていて、新しい
	// バイナリが downloads に置かれているのに誰にも案内されていませんでした。
	// この状態では、エージェント側の修正は端末に永久に届きません。
	//
	// api と agent は同じ Dockerfile の同じ VERSION から焼かれる
	// （server/Dockerfile: `AGENT_VERSION="${VERSION:-$(cat /build/VERSION)}"`）
	// ので、**api 自身のバージョンが、配布されるエージェントのバージョン**です。
	// 環境変数が無ければそれを使います。
	//
	// `dev`（未刻印）のときは案内しません。開発ビルドを配ると、端末が
	// 「dev」に更新されて以後どの版とも比較できなくなります。
	//
	// ★**配布物の置き方を先に決めます。** 作り直したイメージの配布物が署名待ちに
	// 回った（配布ディレクトリは前の署名済みの一式のまま）なら、提示する版は
	// その署名済みの版です。ビルド版を提示すると、提示した版と配る中身がずれて
	// 全端末の更新が止まります —— 2026-10-05 18:54Z に起きた形です。
	agentBinDir := getEnv("AGENT_BIN_DIR", "./downloads")
	// 署名済みルールバンドルの置き場。`edr-cli rules publish` が書いた物を
	// 運用者がここへ置く。api は置かれた物を検証して配るだけ（台帳 P4-21）。
	rulesDir := getEnv("EDR_RULES_DIR", "/srv/rules")
	// **1 つだけ作る。** 配る口・ハートビートの告知・ファンアウトの 3 つが
	// 同じ実体から版を読むようにします（別々に読むと、名乗る版と配る中身が
	// ずれます）。
	agentRulesHandler := handlers.NewAgentRulesHandler(rulesDir)

	// 公開されたルールバンドルを端末へ告げる（設計 3-3-1 の速い方）。
	//
	// **これが無くても配布は止まりません** —— ハートビートの定期確認
	// （30 秒）が取りこぼしの受け皿です。ファンアウトは、公開から端末が
	// 気づくまでの遅れを詰めるためのものです。
	safego.Loop("rulefanout.Watcher", func() {
		(&rulefanout.Watcher{
			Version:  agentRulesHandler,
			Agents:   agentStore,
			Announce: commander,
		}).Run(ctx)
	})
	placement, err := agentdist.Place(agentdist.BakedDir, agentBinDir, Version)
	if err != nil {
		// 配布できないだけで、他の機能は動きます。落とさずに大きく残します。
		slog.Error("配布物の展開に失敗しました。エージェントの配布・更新が古いままになります",
			"src", agentdist.BakedDir, "dst", agentBinDir, "mode", placement.Mode, "error", err)
	}
	updateLatestVersion, updateVersionSource := resolveAgentLatestVersion(
		getEnv("AGENT_LATEST_VERSION", ""), placement.HeldVersion, Version)
	if updateLatestVersion == "" {
		// **黙って無効にしない。** 「案内するものが無い」と「設定し忘れ」を
		// 見分けられるのは、ここで言っておいたときだけです。
		slog.Warn("エージェントの自動更新は案内されません。端末は現在の版のまま留まります",
			"reason", updateVersionSource,
			"hint", "AGENT_LATEST_VERSION を設定するか、VERSION を刻んでビルドしてください")
	} else {
		slog.Info("エージェントの自動更新で案内する版",
			"version", updateLatestVersion, "source", updateVersionSource)
	}

	// ─── 段階配布（migration 505） ─────────────────────────────
	//
	// 新しい版は既定で「カナリアの端末だけ」に配る。1.4.20 が全端末へ同時に
	// 届いて後退を 2 件出したため（docs/design/エージェント更新のカナリア配布.md）。
	// **既定を all にしない** —— 門の置き忘れが 2026-09-29 の状態そのもの。
	// 全台へ一度に出したい配備だけ AGENT_ROLLOUT_START=all を明示する。
	rolloutStart := strings.ToLower(strings.TrimSpace(getEnv("AGENT_ROLLOUT_START", store.RolloutCanary)))
	if rolloutStart != store.RolloutCanary && rolloutStart != store.RolloutAll {
		slog.Warn("AGENT_ROLLOUT_START は canary か all です。canary として扱います",
			"value", rolloutStart)
		rolloutStart = store.RolloutCanary
	}
	canaryHosts := store.ParseRolloutHosts(getEnv("AGENT_CANARY_HOSTS", ""))
	if rolloutStart == store.RolloutCanary && updateLatestVersion != "" {
		logCanaryHosts(ctx, pool, canaryHosts)
	}

	// ─── Agent Binary Downloads ───────────────────────────────
	//
	// **配布ディレクトリは永続パスを bind-mount する前提です。** 署名済み
	// マニフェスト (release.json / .sig) はオフラインの鍵で付けるので配布
	// ディレクトリに置くしかなく、そこがイメージの中だと再ビルドで消えます
	// —— 署名しても次のデプロイで自動更新が 404 に戻る、回しようのない運用に
	// なります。イメージが焼いたバイナリはマウントに隠されない BakedDir に
	// 置き、ここで配布ディレクトリへ展開します（イメージが作っていない
	// ファイルには触れません）。
	//
	// 展開そのもの（agentdist.Place）は、提示する版を決めるために上の
	// 「Agent Auto-Update」で済ませています。**配れている署名済みの一式が
	// あるときは配布ディレクトリに触れず、イメージの配布物は `.staged/<版>/`
	// で署名を待ちます**（ビルドと配布を分ける。docs/ops/リリース署名手順.md）。
	seeded := placement.Written
	// **署名していなければ、エージェントは一台も更新できません。**
	// これまでその事実は端末側のログにしか出ず、サーバの運用者からは
	// 「版を上げて配布物も差し替えた（が誰も更新できない）」状態が正常に見えました。
	// ★**指標にも出します（2026-09-11）。**
	//
	// この WARN は以前からありましたが、**docker logs にしか出ないので誰も
	// 見ていませんでした。** 実測: 配布物 13 件すべてが不一致で、全端末の
	// 自動更新が止まっていました。外形は完全に正常で（manifest も .sig も 200、
	// 版も一致）、`/srv/downloads` には `release.json.bak-*` が 6 本 ——
	// **同じことが繰り返されています。**
	//
	// agentdist.Observe は判定に CheckManifest をそのまま使い、結果を
	// edr_agent_manifest_deliverable に反映します。**新しい判定は作りません。**
	//
	// **食い違いがこの起動での展開 (Seed) から来たなら、ERROR でそう言います**
	// (#1246)。イメージを入れ替えると署名は必ず古くなるので、そのときやる
	// ことは再署名だけです。
	st := agentdist.Observe(agentBinDir, updateLatestVersion)
	if !st.Deliverable() {
		agentdist.ReportDeliverability(st, agentBinDir, seeded)
	} else {
		slog.Info("署名済みリリースマニフェストを確認しました", "version", st.ManifestVersion)
	}

	// ★**配れることと、配っているものが名前どおりかは別です（2026-10-28）。**
	//
	// `edr-agent-linux-amd64-ebpf` を 2 か月配り続けていましたが、中身は
	// `-tags=ebpf`（観測のみ）で、同じディレクトリの通常版とバイト単位で
	// 同一でした —— LSM 強制版は一度も載っていません。整合は取れているので
	// 上の判定は Deliverable、`fault` も全 0 で、**どの監視も鳴りませんでした**。
	//
	// ここでは配布を止めません（止めると全端末の更新が止まります）。
	// 名指しして、直し方を指すだけです。
	agentdist.ReportVariants(st.Variants, agentBinDir)

	// **起動時に 1 回では足りません。** 配布物は main への push で CI が自動
	// 配信するので、**api を再起動しなくても入れ替わります**。2026-09-10 に
	// 実際にそれが起き、気づかれないまま 1 日近く配布が止まりました。
	// **中身が入れ替わったことも残します（2026-09-26）。**
	//
	// これまで残っていたのは「配れるか」だけでした。整合したまま中身だけ
	// 入れ替わると、監視はすべて正常と読みます —— **正しい判定です**（版据え置きの
	// 差し替えは正規の操作、#1229）。ただし記録が無いので、後から
	// 「いつ入れ替わったか」が言えません。2026-09-24 にそれで 2 日かかりました。
	//
	// 記録先は audit_logs です。**置いた主体は分かりません** —— それはホスト側の
	// 監査の役目です（deploy/auditd/edr-dist.rules）。
	safego.Loop("agentdist.Watch", func() {
		agentdist.Watch(ctx, agentBinDir, updateLatestVersion, agentdist.DefaultObserveInterval,
			agentdist.NewContentTracker(auditStore))
	})

	downloadHandler := handlers.NewDownloadHandler(agentBinDir)

	// ─── Session Management ───────────────────────────────────
	sessionStore := store.NewSessionStore(pool)
	authHandler.Sessions = sessionStore // enable login session recording
	sessionHandler := handlers.NewSessionHandler(pool, tokenBlocklist)

	slog.Info("YARAコミュニティルール同期を有効化しました")

	// ─── Dashboard Widget Layout Persistence ─────────────────
	dashboardStore := store.NewDashboardStore(pool)
	dashboardHandler := handlers.NewDashboardHandler(dashboardStore)

	slog.Info("Webhookノーティファイアを開始しました")

	// ─── NATS Event → Webhook Forwarder ──────────────────────
	slog.Info("NATSイベント→Webhookフォワーダーを開始しました")

	// ─── Email MFA ────────────────────────────────────────────
	emailOTPStore := store.NewEmailOTPStore(db)
	// Build SMTP OTP sender from environment variables (falls back to stub logger if not configured)
	var otpEmailSender handlers.EmailSender
	if smtpHost := getEnv("SMTP_HOST", ""); smtpHost != "" {
		otpEmailSender = handlers.NewSMTPOTPSender(handlers.SMTPOTPSenderConfig{
			SMTPHost: smtpHost,
			SMTPPort: getEnv("SMTP_PORT", "587"),
			// **綴りは2組あり、ここだけ SMTP_USER / SMTP_PASS を読んでいた。**
			// `.env.example` が勧める綴りと internal/email が読む綴りが
			// 食い違っていたため、片方しか設定していない環境では
			// 「招待メールは届くのに MFA のコードだけ届かない」
			// （あるいはその逆）になっていた。internal/email/env.go を参照。
			Username: email.SMTPUsernameFromEnv(),
			Password: email.SMTPPasswordFromEnv(),
			From:     getEnv("SMTP_FROM", email.SMTPUsernameFromEnv()),
		})
		slog.Info("Email MFA SMTP送信を有効化しました", "host", smtpHost)
	}
	emailMFAHandler := handlers.NewEmailMFAHandler(emailOTPStore, userStore, otpEmailSender, authHandler)

	// ─── Email Alert Notification Preferences ─────────────────
	notifPrefStore := store.NewNotificationPrefStore(db)
	emailNotifier := notification.NewEmailNotifier(notifPrefStore, nc)
	safego.Loop("emailNotifier.Start", func() { emailNotifier.Start(ctx) })

	// ─── Password Policy ──────────────────────────────────────
	passwordPolicyStore := store.NewPasswordPolicyStore(db)
	passwordPolicyHandler := handlers.NewPasswordPolicyHandler(passwordPolicyStore)
	usersHandler.PolicyStore = passwordPolicyStore // enforce policy on password changes

	// ─── Email Sender (centralised SMTP) ──────────────────────
	mailer := email.NewSenderFromEnv()
	if mailer != nil {
		slog.Info("SMTP メール送信を有効化しました")
	} else {
		slog.Info("SMTP_HOST が未設定のためメール送信はスタブ出力にフォールバックします")
	}

	// ─── Password Reset ───────────────────────────────────────
	passwordResetStore := store.NewPasswordResetStore(db)
	passwordResetHandler := handlers.NewPasswordResetHandler(passwordResetStore, userStore, baseURL, mailer)

	// ─── API Keys ─────────────────────────────────────────────
	apiKeyStore := store.NewAPIKeyStore(pool)

	ingestToken := getEnv("WAZUH_INGEST_TOKEN", "")
	ingestHandler := handlers.NewIngestHandler(pool, ingestToken)

	// ─── License Manager (Migration 190) ──────────────────────
	licenseMgr := license.NewManager(pool)
	if _, err := licenseMgr.GetCurrentLicense(ctx); err != nil {
		slog.Warn("ライセンス情報の読み込みに失敗しました", "error", err)
	}
	slog.Info("ライセンスマネージャーを初期化しました")

	h := api.NewHandlers(
		agentHandler,
		alertHandler,
		eventHandler,
		authHandler,
		settingsHandler,
		usersHandler,
		ingestHandler,
		downloadHandler,
		sessionHandler,
		emailMFAHandler,
		passwordPolicyHandler,
		passwordResetHandler,
	)

	// 有償版だけのハンドラをここで結線する。公開版ではこの呼び出しは何もしない
	// （internal/api/wire_commercial.go が overlay で空実装に差し替わる）。
	// ルート登録より前であればよく、NewHandlers の直後がその最も早い時点。
	h.WireCommercial(ctx, api.CommercialDeps{
		Pool:                pool,
		NATS:                nc,
		AlertStore:          alertStore,
		AgentStore:          agentStore,
		UserStore:           userStore,
		LicenseMgr:          licenseMgr,
		Mailer:              mailer,
		JWTSecret:           jwtSecret,
		FrontendURL:         frontendURL,
		IngestToken:         ingestToken,
		ClaudeKey:           claudeKey,
		AnthropicKey:        anthropicKey,
		Version:             Version,
		AgentLatestVersion:  updateLatestVersion,
		AgentLatestURL:      getEnv("AGENT_LATEST_URL", ""),
		AgentLatestChecksum: getEnv("AGENT_LATEST_CHECKSUM", ""),
		AgentBinDir:         agentBinDir,
		AgentRolloutStart:   rolloutStart,
		AgentCanaryHosts:    canaryHosts,
		Notifier:            dispatcher,
	})

	// ─── WebSocket Real-Time Feed ─────────────────────────────
	h.WebSocket = handlers.NewWebSocketHandler()

	// ─── Alert Action Endpoints (status / enrich) ─────────────
	h.AlertAction = handlers.NewAlertActionHandler(pool)

	// ─── Dashboard Widget Layout ──────────────────────────────
	h.Dashboard = dashboardHandler

	// ─── Dashboard Statistics (time-series KPIs) ──────────────
	h.DashboardStats = handlers.NewDashboardStatsHandler(pool)

	// ─── Agent Installer Scripts ──────────────────────────────
	installerHandler := handlers.NewInstallerHandler(
		getEnv("SERVER_URL", "http://localhost:8080"),
		agentBinDir,
	)
	// ingestion が mTLS のとき、配るインストーラも CA を持たせて TLS で登録させる。
	// ingestion と同じ CA（certs_data ボリュームの ca.crt）を使う。
	// ingestion の TLS_ENABLED と同じ読み方をする。ずれると、配ったスクリプトの
	// 端末は繋がらない（ingestion が mTLS なのに平文のスクリプトを配る、など）。
	// 読み方は ingestion と共通（config.IngestionTLS。値が無ければ mTLS、
	// compose が「.env に無い」を伝える legacy-unset なら平文）。
	ingestionTLS, err := edrconfig.IngestionTLS("INGESTION_TLS_ENABLED")
	if err != nil {
		slog.Error("INGESTION_TLS_ENABLED を読めません", "error", err)
		os.Exit(1)
	}
	if ingestionTLS.Enabled() {
		installerHandler.SetIngestionTLS(filepath.Join(getEnv("CERT_DIR", "./certs"), "ca.crt"))
	}
	h.Installer = installerHandler

	// ─── Agent mTLS Certificate Authority ────────────────────
	caManager, err := cert.NewCAManager(getEnv("CERT_DIR", "./certs"))
	if err != nil {
		// Error で残す。ここで失敗すると端末の登録と証明書の更新が止まるが、
		// api 自体は healthy のまま動き続ける（非 root 化で ca.key が読めない形。見直し B8）。
		slog.Error("CA初期化に失敗しました。端末の登録・証明書の更新はできません", "error", err)
	}
	if caManager != nil {
		// インストーラ（deploy/install）はここから CA を受け取る。
		h.Cert = handlers.NewCertHandler(caManager)
		slog.Info("エージェントmTLS CAを初期化しました")
	}

	// ─── OpenAPI / Swagger UI Docs ────────────────────────────
	docsHandler := handlers.NewDocsHandler("./docs/openapi.yaml")
	h.Docs = docsHandler

	// ─── Email Verification ───────────────────────────────────
	h.EmailVerify = handlers.NewEmailVerificationHandler(pool, baseURL, mailer)

	// ─── User Preferences ─────────────────────────────────────
	userPrefsStore := store.NewUserPreferencesStore(pool)
	h.UserPreferences = handlers.NewUserPreferencesHandler(userPrefsStore)

	// ─── Metrics: agent / alert count poller ──────────────────
	//
	// Also feeds the gauges the Prometheus alert rules key on. AgentsOffline and the
	// open-alert gauges had no writer at all, so AgentOffline and
	// CriticalAlertsUnacknowledged could never fire — a silent alerting gap that
	// looks exactly like "nothing is wrong". See metrics.OpenAlerts.
	safego.Loop("api.online-agent-poller", func() {
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				tick.Run(ctx, "agent_gauge_poller", func(ctx context.Context) {
					if _, total, err := agentStore.ListAgents(ctx, store.AgentFilter{
						Status: "online", Limit: 1, Offset: 0,
					}); err != nil {
						// **数えられなかったとき、gauge は前の値のまま
						// 残ります。** 0 になるより悪い形です —— 画面は
						// 動いているように見えます。
						tick.Fail(ctx, err, "オンライン端末数を数えられませんでした")
					} else {
						metrics.AgentsOnline.Store(int64(total))
						metrics.ActiveAgents.Set(float64(total))
					}
					// 'offline' only — 'inactive' is a retired host and must not alert
					// (P5-10: readers that treated inactive as offline produced endless
					// alerts for decommissioned machines).
					if _, off, err := agentStore.ListAgents(ctx, store.AgentFilter{
						Status: "offline", Limit: 1, Offset: 0,
					}); err != nil {
						tick.Fail(ctx, err, "オフライン端末数を数えられませんでした")
					} else {
						metrics.AgentsOffline.Set(float64(off))
					}
					if _, open, err := alertStore.ListAlerts(ctx, store.AlertFilter{
						Status: "open", Limit: 1, Offset: 0,
					}); err != nil {
						tick.Fail(ctx, err, "未対応アラート数を数えられませんでした")
					} else {
						metrics.OpenAlerts.Set(float64(open))
					}
					if _, crit, err := alertStore.ListAlerts(ctx, store.AlertFilter{
						Status: "open", Severity: 10, Limit: 1, Offset: 0,
					}); err != nil {
						tick.Fail(ctx, err, "重大アラート数を数えられませんでした")
					} else {
						metrics.OpenAlertsCritical.Set(float64(crit))
					}
					// 直近の窓に入ったアラートを数え直す。**増分ではなく
					// 毎回全部数える**ので、台を増やしても二重計上にならず
					// （どの台も同じ値を答える。画面は max で読む）、
					// 遅れてコミットされた行も次の回で入る。
					if counts, err := alertStore.CountCreatedRecently(ctx, metrics.AlertsRecentWindow); err != nil {
						tick.Fail(ctx, err, "作成されたアラートを数えられませんでした（edr_alerts_created_recent が止まります）")
					} else {
						// **0 の系列も必ず出す。** 出さないと「系列が無い」と
						// 「0 件」が区別できず、画面は空白になる。
						byWord := make(map[string]int, len(metrics.SeverityWords))
						for _, w := range metrics.SeverityWords {
							byWord[w] = 0
						}
						for sev, n := range counts {
							byWord[metrics.SeverityWord(sev)] += n
						}
						for w, n := range byWord {
							metrics.AlertsCreatedRecent.WithLabelValues(w).Set(float64(n))
						}
					}
				})
			}
		}
	})

	slog.Info("レポートメール配信スケジューラーを開始しました")

	// ─── IOC Expiry Sweeper ───────────────────────────────────
	// Deactivate IOCs whose STIX valid_until (expires_at) has passed.
	iocExpirySweeper := scheduler.NewIOCExpirySweeper(pool, time.Hour)
	safego.Loop("iocExpirySweeper.Run", func() { iocExpirySweeper.Run(ctx) })
	slog.Info("IOC失効スイーパーを開始しました")

	// ─── Agent Offline Detection ──────────────────────────────
	// **端末が落ちたことを通知します。** 実測 (2026-09-29, 検証EC2) では
	// 出自 heartbeat の severity 8 が 30 日で 7 件あり、**通知は全期間で
	// 0 件**でした。チャンネルの下限は 8 なので、繋げば届きます。
	//
	// ここは `status = 'online'` の端末が落ちた瞬間にだけ通り、直後に
	// status が変わるので **1 回の離脱につき 1 件**です。30 日で 7 件と
	// いう実測がそれを示しています。
	//
	// **ハートビート監視はここの 1 本だけです**（台帳 P4-21。detection にあった
	// 同じ役の監視は 2026-12-16 に外した）。閾値の環境変数もここで読む。
	hbTimeout := getEnvInt("HEARTBEAT_TIMEOUT_MINUTES", 5)
	hbInterval := getEnvInt("HEARTBEAT_INTERVAL_MINUTES", 2)
	heartbeatMonitor := scheduler.NewHeartbeatMonitor(pool).WithNotifier(dispatcher).WithTimings(hbTimeout, hbInterval)
	safego.Loop("heartbeatMonitor.Run", func() { heartbeatMonitor.Run(ctx) })
	slog.Info("ハートビートモニターを開始しました", "通知", "有効",
		"timeout_minutes", hbTimeout, "interval_minutes", hbInterval)

	// ─── Endpoint health (per host, for post-release regressions) ─────
	// 上の gauge は fleet 全体の台数で、どの端末かを持たない。こちらは
	// ホストごとの最終受信と種別ごとの件数を出し、判定は Prometheus の
	// edr_endpoint_health ルールに任せる。
	safego.Loop("scheduler.EndpointHealthExporter", func() { scheduler.NewEndpointHealthExporter(agentStore, 0).Run(ctx) })
	// ─── カナリアの自動昇格（migration 520） ──────────────────
	// 結線は rollout_commercial.go（公開版は段階配布を持たない）。
	startRolloutPromoter(ctx, pool, nc)

	// ─── 非カナリアが取り残されているのを鳴らす ────────────────
	//
	// 昇格ワーカーは正しく動くが、**配布の間隔が浸す時間（既定 6 時間）より
	// 短いと、前の版が全台へ昇格する前に次の版がカナリアを始める**。
	// 「いま配っている版」は started_at が最新のものなので、前の版の昇格は
	// 無意味になり、非カナリアはその版を一度も受け取らない。
	//
	// 実測 (2026-11-16): 1.4.44（04:20Z）と 1.4.45（09:36Z）の間隔が
	// 5 時間 16 分で、端末 3 台が 1.4.44 を飛ばして 2 版遅れになった。
	// **それを鳴らすものが無かった。**
	// ★**「いま」は履歴の先頭ではなく、端末に案内している版で決める。**
	// `EnsureAgentRollout` は既にある行を触らないので、巻き戻すと
	// `started_at` が最新の行は捨てた版のまま残る（Codex の指摘）。
	versionLagObserver := scheduler.NewAgentVersionLagObserver(
		agentStore,
		store.NewAgentRolloutStore(pool),
		func() string { return updateLatestVersion },
	)
	safego.Loop("versionLagObserver.Run", func() { versionLagObserver.Run(ctx) })
	slog.Info("版の遅れの観測を開始しました", "閾値", "2 版以上で警報（1 版は浸し中の正常）")
	// ─── 版の申告と実体の食い違い（migration 519） ────────────
	//
	// #1430 で未認証のハートビートが申告した身元を捨てるようにした結果、
	// **画面の版が実体と食い違ったまま誰にも分からなくなった**（2026-10-06、
	// ENDPOINT-01 は 1.4.25 を稼働しているのに画面は 1.4.21。WARN は 90 分で
	// 182 回出ていたが docker logs にしか出ない）。ここが 0 でない間は
	// 画面の版を信じない。
	versionClaimObserver := scheduler.NewVersionClaimObserver(agentStore)
	safego.Loop("versionClaimObserver.Run", func() { versionClaimObserver.Run(ctx) })
	slog.Info("版の申告の観測を開始しました", "metric", "edr_agent_version_claim_unverified")

	// ─── カナリアが艦隊を覆っているか（2026-12-02） ────────────
	// 結線は rollout_commercial.go（公開版は段階配布を持たない）。
	startCanaryCoverageObserver(ctx, pool, nc, canaryHosts)

	// ─── 入力の来ない検知ルール（P1-22） ──────────────────────
	//
	// pipe_created は 8 か月ゼロで、sev 9・自動隔離のルールが発火しえなかった。
	// 判定は curate-analyze -inputs にあったが誰も回していなかったので、
	// 定期的にメトリクスにして警報で拾う。
	safego.Loop("scheduler.RulesInputObserver", func() { scheduler.NewRulesInputObserver(pool).Run(ctx) })
	slog.Info("入力の来ない検知ルールの観測を開始しました", "metric", "edr_detection_rules_without_input")

	// ─── Alert Deduplication ──────────────────────────────────
	alertDeduplicator := dedup.NewAlertDeduplicator(pool)
	safego.Loop("alertDeduplicator.Run", func() { alertDeduplicator.Run(ctx) })

	// ─── Incident Auto-Escalation ─────────────────────────────
	incidentEscalator := scheduler.NewIncidentEscalator(pool)
	safego.Loop("incidentEscalator.Run", func() { incidentEscalator.Run(ctx) })
	slog.Info("インシデントエスカレーターを開始しました")

	// ─── Daily Security Digest Scheduler ─────────────────────
	digestRecipients := []string{}
	if r := getEnv("DIGEST_RECIPIENTS", ""); r != "" {
		for _, addr := range strings.Split(r, ",") {
			if addr = strings.TrimSpace(addr); addr != "" {
				digestRecipients = append(digestRecipients, addr)
			}
		}
	}
	digestScheduler := scheduler.NewDigestScheduler(pool, digestRecipients)
	safego.Loop("digestScheduler.Run", func() { digestScheduler.Run(ctx) })
	slog.Info("日次セキュリティダイジェストスケジューラーを開始しました")

	// ─── Security Metrics Collector ───────────────────────────────
	// Snapshots security KPIs (agents, alerts, incidents) into
	// security_metrics_history hourly so the metrics/trend dashboard has real
	// data instead of an empty table.
	safego.Loop("scheduler.SecurityMetricsCollector", func() { scheduler.NewSecurityMetricsCollector(pool, time.Hour).Run(ctx) })
	slog.Info("セキュリティメトリクス収集スケジューラーを開始しました")

	// ─── Security KPI Collector ───────────────────────────────────
	// Seeds the built-in KPI definitions and records a daily measurement for each
	// (agent uptime, open critical alerts, MTTR, …) so the KPI dashboard shows
	// real, self-updating data instead of an empty table.
	safego.Loop("scheduler.SecurityKPICollector", func() { scheduler.NewSecurityKPICollector(pool, 24*time.Hour).Run(ctx) })
	slog.Info("セキュリティKPI収集スケジューラーを開始しました")

	// ─── Automatic Database Backups ───────────────────────────────

	agentHealthAlerter := scheduler.NewAgentHealthAlerter(pool, nc)
	safego.Loop("agentHealthAlerter.Run", func() { agentHealthAlerter.Run(ctx) })
	slog.Info("エージェントヘルスアラーターを開始しました")

	// ─── Cloud Workload Monitoring Poller ─────────────────────

	// ─── Session Cleanup ──────────────────────────────────────
	safego.Loop("api.session-cleanup", func() {
		tick.Register("session_cleanup", sessionCleanupInterval)
		ticker := time.NewTicker(sessionCleanupInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				tick.Run(ctx, "session_cleanup", func(ctx context.Context) {
					if err := sessionStore.CleanupExpired(ctx); err != nil {
						// **期限切れのセッションが残り続けます。**
						tick.Fail(ctx, err, "期限切れセッションを掃除できませんでした")
					}
				})
			}
		}
	})
	slog.Info("クラウドワークロード監視ポーラーを開始しました")

	// ─── Detailed Health Check Handler ───────────────────────
	h.DetailedHealth = handlers.NewDetailedHealthHandler(pool, nc, Version)

	h.UserProfile = handlers.NewUserProfileHandler(auditStore, notifPrefStore)

	// ─── Agent Config Schema & Overrides ─────────────────────
	h.AgentConfig = handlers.NewAgentConfigHandler(pool)

	// ─── Agent Version Checker ────────────────────────────────
	versionChecker := scheduler.NewVersionChecker(pool)
	safego.Loop("versionChecker.Run", func() { versionChecker.Run(ctx) })
	slog.Info("エージェントバージョンチェッカーを開始しました")

	// ─── TLS Certificate Expiry Checker ───────────────────────
	safego.Loop("scheduler.CertExpiryChecker", func() { scheduler.NewCertExpiryChecker(pool, nc).WithNotifier(dispatcher).Run(ctx) })
	slog.Info("TLS証明書有効期限チェッカーを開始しました")

	// ─── Agent mTLS Certificate Renewer ───────────────────────
	safego.Loop("scheduler.AgentCertRenewer", func() { scheduler.NewAgentCertRenewer(agentStore, nc).Run(ctx) })

	// ─── CA signer (internal only) ──────────────────────────────
	// 端末証明書と取り込み口のサーバ証明書は、ここで署名する。ingestion は
	// CA の秘密鍵を持たず、この口に依頼する（internal/casigner）。
	startCASigner(ctx, agentStore)
	slog.Info("エージェントmTLS証明書更新チェッカーを開始しました")

	// ─── MDM Credential Expiry Checker ────────────────────────
	safego.Loop("scheduler.MDMCredentialExpiryChecker", func() { scheduler.NewMDMCredentialExpiryChecker(pool, nc).WithNotifier(dispatcher).Run(ctx) })
	slog.Info("MDM資格情報有効期限チェッカーを開始しました")

	// ─── Retroactive IOC Hunter ───────────────────────────────
	// detection.IOCMatcher (in cmd/detection) covers "new events × all IOCs";
	// this covers "historical events × newly-added IOCs" so a freshly-synced
	// feed (e.g. ThreatFox) surfaces intrusions that already happened.
	// 30-day lookback, 6h cadence.
	safego.Loop("scheduler.RetroIOCHunter", func() { scheduler.NewRetroIOCHunter(pool, nc, 30, 6*time.Hour).WithNotifier(dispatcher).Run(ctx) })
	slog.Info("レトロアクティブIOCハンターを開始しました")

	// ─── Remediation Engine (早期初期化: Detection Pipeline が参照するため) ──
	earlyRemediationEngine := remediation.NewEngine(pool, nc)
	earlyRemediationEngine.SetIsolator(gatekeeper)
	// notify アクションを画面の通知チャンネル（Slack など）へ届ける。繋がないと
	// NATS の remediation.notifications へ出すだけで、購読者が居ない（台帳 P5-48）。
	earlyRemediationEngine.SetNotifier(dispatcher)
	remediation.LoadBuiltins(earlyRemediationEngine)
	// **運用者が足したルールを表から読む。** 読まないと、画面から登録した
	// 自動対応が再起動のたびに消え、組み込み 4 本だけで動き続ける。一覧には
	// 4 本並ぶので空ではなく、**消えたことが異常に見えない。**
	if n, err := earlyRemediationEngine.LoadRulesFromDB(ctx); err != nil {
		slog.Warn("自動修復エンジン: ルールの読み込みに失敗しました。組み込みルールのみで動きます",
			"error", err)
	} else {
		slog.Info("自動修復エンジン: ルールを読み込みました", "from_db", n)
	}
	if err := earlyRemediationEngine.LoadExclusionsFromDB(ctx); err != nil {
		slog.Warn("自動修復エンジン: 除外リストの読み込みに失敗しました", "error", err)
	}
	// 観察モード（台帳 P5-48）。指定した規則は当たったことを記録するだけで、端末へは
	// 何も送らない。有効にする前に当たり方を測るため。組み込みの切り替えは再起動で
	// 戻るので、環境変数で渡す。規則を読んだ後に設定する（綴りの誤りを見分けるため）。
	if ids := remediation.ParseObserveRules(os.Getenv("REMEDIATION_OBSERVE_RULES")); len(ids) > 0 {
		if unknown := earlyRemediationEngine.SetObserveRules(ids); len(unknown) > 0 {
			slog.Warn("自動修復エンジン: REMEDIATION_OBSERVE_RULES に、どの規則にも当たらない ID があります（綴りを確かめてください）",
				"unknown", unknown)
		}
		slog.Info("自動修復エンジン: 観察モードの規則（当たっても何も送りません）", "rules", ids)
	}
	// server-detect の警報（IOC・相関・DB の Sigma など）も修復へ渡す。隔離を含む規則は
	// この経路では走らせない（隔離は server-detect が規則の auto_isolate で決める）。台帳 P5-48。
	// ★**規則と除外を読んだ後に始める。** 先に始めると、起動直後に届いた警報が
	// 空の除外一覧（未読扱いでもない）で修復され、除外した端末にも検疫やプロセス終了が
	// 走りうる（#2224 の Codex の指摘）。
	if _, err := detection.SubscribeDetectAlertsForRemediation(nc, earlyRemediationEngine); err != nil {
		slog.Error("server-detect の警報を修復へ渡す購読を始められません。IOC・相関の警報では自動対応が動きません", "error", err)
	}
	slog.Info("自動修復エンジンを初期化しました (早期)")

	// ─── Correlation Engine (早期初期化: Detection Pipeline が参照するため) ──
	correlationEngine := correlation.NewEngine(pool)
	correlation.LoadBuiltins(correlationEngine)
	slog.Info("相関エンジンを初期化しました", "builtin_rules", len(correlationEngine.ListRules()))

	// ─── Detection Pipeline (Sigma + UEBA Anomaly) ────────────
	pipeline := detection.NewAlertPipeline(pool, nc)
	// raw_event を alertStore と同じ規則で書く（テナント鍵があれば暗号化）。
	pipeline.SetRawEventEncoder(alertStore.EncodeRawEvent)
	pipeline.SetRemediationEngine(earlyRemediationEngine)
	pipeline.SetCorrelationEngine(correlationEngine)
	// テナントの Sigma ルール（段階 2）は端末のテナントにだけ当てる。控え 5 分。
	pipeline.SetTenantResolver(detection.NewCachedTenantResolver(
		func(ctx context.Context, agentID string) (string, error) {
			return store.LookupAgentTenant(ctx, pool, agentID)
		}, 5*time.Minute))

	// ★ これが無いと、**このプロセスが作ったアラートは一通も通知されない。**
	//
	// dispatcher は上で既に組んである (チャンネル読み込み + NATS 再購読つき) が、
	// 使い道は設定画面のテスト送信だけで、アラート経路に繋がっていなかった。
	// 抑制で起きたことと同じ型で、#647 以降リアルタイムのアラートを作るのは
	// この pipeline なのに、通知を呼ぶコードは server-detect に残っていた。
	pipeline.SetNotifier(dispatcher)

	// ─── 抑制ルール (運用者が UI で作るもの) ──────────────────
	//
	// ★ ここが繋がっていないと、抑制ルールを作ってもアラートが止まらない。
	//
	// 抑制エンジンは前からあり server-detect は起動時から見ていたが、P4-6 (#647)
	// で DB Sigma ルールの所有権が server-api に移り、リアルタイムのアラートは
	// ほぼ全部この AlertPipeline が作るようになった。**アラートを作る側が
	// 入れ替わったのに結線が移らなかった**ため、UI 上は有効に見える抑制ルールが
	// 実際には何も抑えていない、という状態が残っていた。
	//
	// 読み込みは 5 分ごと + 起動時。ローダは server-detect と同じ実装
	// (PoolSuppressionLoader) なので、両プロセスが同じ行を同じ解釈で見る。
	suppressionMatcher := detection.NewSuppressionMatcher(detection.NewPoolSuppressionLoader(pool))
	suppressionMatcher.Start(ctx)
	pipeline.SetSuppressionMatcher(suppressionMatcher, suppressionStore)
	// 自分の封じ込め操作が端末のファイアウォールを変え、それをファイアウォール改変の
	// ルールが検知する自己検知ループを止める。detection/self_remediation_suppression.go
	pipeline.SetSelfRemediationSuppressor(detection.NewSelfRemediationSuppressor(responseActionStore))
	slog.Info("抑制ルールを AlertPipeline に結線しました", "count", suppressionMatcher.Count())
	// UI から抑制ルールを作った直後に効かせる。suppressions_handler.go が
	// suppressions.invalidate を publish しており、server-detect は最初から
	// 購読していた。こちらだけ 5 分待たされると、「作ったのに止まらない」を
	// 運用者が結線漏れと区別できない。
	if nc != nil {
		safego.Go("api.suppressions-invalidate-subscriber", func() {
			sub, err := nc.Subscribe("suppressions.invalidate", safego.Callback("api.nats:suppressions.invalidate", func(_ *nats.Msg) {
				suppressionMatcher.RefreshNow(ctx)
				slog.Info("抑制ルールキャッシュをリフレッシュしました (NATS シグナル)")
			}))
			if err != nil {
				slog.Warn("suppressions.invalidate購読に失敗しました", "error", err)
				return
			}
			<-ctx.Done()
			_ = sub.Unsubscribe()
		})
	}
	// ルールを書いた直後に効かせる（段階 2）。rules_handler.go などが rules.invalidate を
	// publish しており、server-detect は最初から購読していたが、こちらは起動時に読むだけ
	// だった —— テナントの管理者がルールを作っても api の検知には api を再起動するまで
	// 効かなかった。読み直しは別の評価器に組んでから差し替える（空の瞬間を作らない）。
	if nc != nil {
		safego.Go("api.rules-invalidate-subscriber", func() {
			sub, err := nc.Subscribe("rules.invalidate", safego.Callback("api.nats:rules.invalidate", func(_ *nats.Msg) {
				pipeline.ReloadSigmaRules()
			}))
			if err != nil {
				slog.Warn("rules.invalidate購読に失敗しました", "error", err)
				return
			}
			<-ctx.Done()
			_ = sub.Unsubscribe()
		})
	}
	sigmaEval := pipeline.GetSigmaEvaluator()
	// Load built-in MITRE ATT&CK-aligned Sigma rules first
	builtinCount := detection.LoadBuiltinRules(sigmaEval)
	slog.Info("組み込みSigmaルールを読み込みました", "count", builtinCount)
	if err := sigmaEval.LoadRulesFromDB(pool); err != nil {
		slog.Warn("Sigmaルールの読み込みに失敗しました", "error", err)
	} else {
		slog.Info("Sigmaルールを読み込みました", "count", sigmaEval.RuleCount())
	}
	if err := pipeline.GetAnomalyDetector().LoadBaselinesFromDB(pool); err != nil {
		slog.Warn("UEBAベースラインの読み込みに失敗しました", "error", err)
	}
	// 読み込むだけで書き戻していなかったので、上の Load は常に空の表を読んでいた。
	// RunPersistence の doc コメント参照。
	//
	// ★**終了時の保存を main が待つ（finalFlush）。** RunPersistence は ctx が
	// 切れるともう一度保存してから戻るが、以前は main がそれを待たずに DB を
	// 閉じていたので、その保存は毎回 closed pool で失敗していた（実測
	// 2026-11-09: 再起動 1 回で 134 行）。再起動のたびに、前回の保存からの学習が
	// 失われていた。
	finalFlush.Add(1)
	safego.Go("api.ueba-baseline-persistence", func() {
		defer finalFlush.Done()
		pipeline.GetAnomalyDetector().RunPersistence(ctx, pool,
			time.Duration(getEnvInt("UEBA_BASELINE_SAVE_MINUTES", 10))*time.Minute)
	})
	// ユーザー定義ルール (custom_alert_rules)。UI から作れるのに評価する側が
	// 無く、ずっと何も起きていなかった経路。
	if err := pipeline.ReloadCustomRules(ctx); err != nil {
		slog.Warn("ユーザー定義アラートルールの読み込みに失敗しました", "error", err)
	}
	// Start は JetStream → core NATS の順に降格し、どちらも張れなかった場合だけ
	// エラーを返す。つまり非 nil = 検知が 1 件も動いていない。goroutine で
	// 投げっぱなしにしていたため、その状態でも直後の Info だけが出て
	// 「開始しました」に見えていた。
	safego.Go("api.alert-pipeline-start", func() {
		if err := pipeline.Start(ctx); err != nil && ctx.Err() == nil {
			slog.Error("検知パイプラインが起動できませんでした(アラートは生成されません)",
				"error", err)
		}
	})
	slog.Info("検知パイプラインを開始しました")

	// ─── Vulnerability Scanner ────────────────────────────────
	safego.Loop("scheduler.VulnerabilityScanner", func() { scheduler.NewVulnerabilityScanner(pool, nc).WithNotifier(dispatcher).Run(ctx) })
	slog.Info("脆弱性スキャナーを開始しました")

	// ─── CVE 台帳の取り込み（NVD + CISA KEV）──────────────────
	// スキャナが「どの端末がどの CVE に当たったか」を積み、こちらが
	// 「その CVE は何なのか」を埋める。片方だけでは脆弱性一覧が
	// CVE ID と点数しか出せない。
	safego.Loop("scheduler.CVECatalogSync", func() { scheduler.NewCVECatalogSync(pool).Run(ctx) })

	// ─── CPE によるバージョン照合 ─────────────────────────────
	// 在庫のソフトを「そのバージョンに実際に影響する CVE」へ結びつける。
	// これが無いと、脆弱性スキャナはソフト名しか手がかりが無く、
	// バージョンを問わず最も CVSS の高い CVE を当ててしまう。
	safego.Loop("scheduler.CPEMatcher", func() { scheduler.NewCPEMatcher(pool).Run(ctx) })

	// ─── ディストリの修正状況（Ubuntu Security）─────────────
	// CPE 照合は上流バージョンしか見られない。ディストリがバックポートで
	// 直した CVE を「未修正」のまま並べないよう、修正版と突き合わせる。
	safego.Loop("scheduler.DistroFixSync", func() { scheduler.NewDistroFixSync(pool).Run(ctx) })
	slog.Info("CVE台帳の取り込みを開始しました",
		"KEV", scheduler.KEVSyncEnabled(os.Getenv("KEV_SYNC_ENABLED")),
		"NVD", scheduler.NVDLookupEnabled(os.Getenv("NVD_LOOKUP_ENABLED")))

	// ─── SOC デイリーブリーフィング（毎朝8時）────────────────
	var natsPub func(string, []byte) error
	if nc != nil {
		natsPub = func(subject string, data []byte) error {
			return nc.Publish(subject, data)
		}
	}
	briefingSlackURL := os.Getenv("BRIEFING_SLACK_WEBHOOK_URL")
	briefingWebhookURL := os.Getenv("BRIEFING_WEBHOOK_URL")
	// 専用の BRIEFING_SMTP_* が無ければ共通の SMTP_* を使う。
	briefingSMTP := email.BriefingSMTPFromEnv()
	briefingSched := scheduler.NewDailyBriefingScheduler(pool, 8, natsPub, briefingSlackURL, briefingWebhookURL).
		WithEmail(briefingSMTP.Host, briefingSMTP.Port, briefingSMTP.User, briefingSMTP.Pass,
			briefingSMTP.From, os.Getenv("BRIEFING_EMAIL_TO"))
	safego.Loop("briefingSched.Run", func() { briefingSched.Run(ctx) })
	slog.Info("SOCデイリーブリーフィングスケジューラーを開始しました（毎朝8時）",
		"slack_enabled", briefingSlackURL != "",
		"webhook_enabled", briefingWebhookURL != "",
		"email_enabled", email.BriefingEmailEnabled(),
	)

	// ─── Dark Web Monitor ─────────────────────────────────────
	// オプトイン。有効にすると起動直後に ransomwatch / ransomware.live へ
	// 外向き HTTPS が出るため、明示的に true を設定した場合だけ動かす。
	// 「既定では何も外に出ない」を実装側で保証するのはここ。
	darkwebEnabled := scheduler.DarkWebEnabled(os.Getenv("DARKWEB_MONITOR_ENABLED"))
	torProxy := os.Getenv("TOR_PROXY_URL")
	darkwebSched := scheduler.NewDarkWebScheduler(pool, torProxy, darkwebEnabled)
	// 即時通知設定（検知時に別途 Slack/Webhook へ緊急通知）
	darkwebSlack := os.Getenv("DARKWEB_ALERT_SLACK_WEBHOOK_URL")
	darkwebWebhook := os.Getenv("DARKWEB_ALERT_WEBHOOK_URL")
	darkwebEmailTo := os.Getenv("DARKWEB_ALERT_EMAIL_TO")
	if darkwebSlack != "" || darkwebWebhook != "" || darkwebEmailTo != "" {
		var ec *scheduler.EmailConfig
		if darkwebEmailTo != "" {
			ec = &scheduler.EmailConfig{
				Host: briefingSMTP.Host,
				Port: briefingSMTP.Port,
				User: briefingSMTP.User,
				Pass: briefingSMTP.Pass,
				From: briefingSMTP.From,
				To:   darkwebEmailTo,
			}
		}
		darkwebSched = darkwebSched.WithAlertNotify(darkwebSlack, darkwebWebhook, ec)
	}
	safego.Loop("darkwebSched.Run", func() { darkwebSched.Run(ctx) })
	slog.Info("ダークウェブ監視スケジューラーを開始しました",
		"enabled", darkwebEnabled,
		"tor_proxy", torProxy,
	)

	// ─── Alert Enrichment Pipeline ────────────────────────────
	slog.Info("アラートエンリッチメントパイプラインを開始しました")

	// スケジュールレポートの実行は reports.Scheduler が担当する (下方で起動)。
	// ここには scheduler.ReportGenerator という 2 つめのループが存在していたが、
	// 同じ scheduled_reports テーブルを、存在しない列名 (next_run_at) で読み書き
	// していた。次回実行時刻の絞り込みが効かず、有効なレポートを 5 分ごとに
	// 無条件で再生成し続けていた (実測: 3 tick で 3 本、next_run が翌日でも生成)。
	// 生成物の記録先も存在しない reports テーブルで、recipients も未使用だった。

	// ─── Dead Agent Cleanup Scheduler ─────────────────────────
	safego.Loop("scheduler.DeadAgentCleanup", func() { scheduler.NewDeadAgentCleanup(pool, nc).Run(ctx) })
	// 契約台数の観測（利用規約 §7.2 の翌月精算の根拠。台帳 P3-3）。
	// **登録の経路だけでは足りない** —— 休眠から復帰した端末は心拍だけで戻るので、
	// 登録を 1 件も通さずに台数が増え得る。
	safego.Loop("scheduler.SeatUsageSampler", func() { scheduler.NewSeatUsageSampler(pool, licenseMgr).Run(ctx) })
	slog.Info("デッドエージェントクリーンアップスケジューラーを開始しました")

	// ─── Stale Open Alert Closer ──────────────────────────────
	// **下の Data Retention は open を消しません**（対象は終了済み＝
	// `alertstatus.Closed` だけ）。閉じる人がいなければ open は永久に
	// 残り、保持日数をどう縮めても減りません。
	// 検証EC2 では 280,975 件が open のまま積み上がっていました。
	safego.Loop("scheduler.StaleAlertCloser", func() { scheduler.NewStaleAlertCloser(pool).Run(ctx) })

	// ─── Stale Incident Closer ────────────────────────────────
	// **incidents にも同じことが起きています。** 誰も閉じなければ永久に
	// 残り、保持期間も「終わっている」ものしか見ないので減りません。
	// 検証EC2 の実測 (2026-09-06): 217 件中 **解決済み 0 件**（5 か月）。
	//
	// `alerts` と違い、既定で重大度 8 以下に絞ります —— 9-10 は
	// 「まだ誰も見ていない重大事案」で、自動で閉じるのは未対応を
	// 減らすのではなく**見えなくする**ことなので。
	safego.Loop("scheduler.StaleIncidentCloser", func() { scheduler.NewStaleIncidentCloser(pool).Run(ctx) })

	// ─── Data Retention Cleaner ───────────────────────────────
	// 保持日数は環境変数で調整可能（デフォルト: alerts=180日, playbook=180日）
	//
	// **alerts は 90 → 180 に延ばしました (2026-09-04)。** 同時に削除対象へ
	// `auto_resolved` を入れたので、90 のままだと「仕組みが閉じた分」が
	// 初回実行で一気に消えます。証跡としての性質を考えて、消える側を
	// 広げるぶん期間は長く取ります。`open`/`investigating` は従来どおり
	// **保持期間に関わらず消しません**。
	alertRetainDays := getEnvInt("ALERT_RETAIN_DAYS", 180)
	playbookRetainDays := getEnvInt("PLAYBOOK_RETAIN_DAYS", 180)
	// 監査ログは既定 0（消さない）。床（3 年）を下回る指定は
	// `WithAuditRetention` が 0 へ寄せ、ERROR を 1 行出す。**床の検査は
	// ここではなくあちらに置いてある** —— 組み立て経路が増えたときに
	// 素通りしないため。ここで読むのは、起動ログに出す実効値だけ。
	auditRetainDays, _ := scheduler.AuditRetentionOrFloor(getEnvInt("AUDIT_RETAIN_DAYS", 0))
	safego.Loop("scheduler.DataRetentionCleaner", func() {
		scheduler.NewDataRetentionCleaner(pool, alertRetainDays, playbookRetainDays, 365).
			WithAuditRetention(getEnvInt("AUDIT_RETAIN_DAYS", 0)).
			WithUEBARetention(getEnvInt("UEBA_RETAIN_DAYS", 90)).Run(ctx)
	})
	slog.Info("データ保持クリーナーを開始しました",
		"alert_retain_days", alertRetainDays,
		"playbook_retain_days", playbookRetainDays,
		// 0 は「監査ログを消さない」。**起動ログに出しておく** ——
		// 2026-12-02 まで、監査ログの保持がどうなっているかは起動ログの
		// どこにも出ていなかった。
		"audit_retain_days", auditRetainDays,
	)

	// ─── API Key Rotator Scheduler ────────────────────────────
	slog.Info("APIキーローテーターを開始しました")

	// ─── Hunt Scheduler ───────────────────────────────────────
	// 起動は WireNoncore（internal/api/wire_noncore.go）に置いた。脅威ハンティングは
	// 公開版に無く、ここで直に起動すると公開版の server がビルドできない。

	// ─── Compliance Scorer Scheduler ──────────────────────────
	slog.Info("コンプライアンススコアラーを開始しました")

	// ─── CSPM 定期スキャン ─────────────────────────────────────
	// 引受情報 (ロール ARN + 外部 ID) が設定済みの AWS アカウントだけを
	// 対象にするので、未設定の環境では何もしない。
	//
	// EDR_CSPM_SCAN_INTERVAL_HOURS=0 で停止できる。顧客の AWS に対する
	// API 呼び出しなので、止める手段を rebuild 無しで用意しておく。

	// ─── Asset Criticality Scorer Scheduler ───────────────────
	safego.Loop("scheduler.AssetCriticalityScorer", func() { scheduler.NewAssetCriticalityScorer(pool).Run(ctx) })
	slog.Info("資産重要度スコアラーを開始しました")

	// ─── Compliance Posture Alerter ───────────────────────────
	// Turns collected encryption/hardening posture into open alerts.
	safego.Loop("scheduler.ComplianceAlerter", func() { scheduler.NewComplianceAlerter(pool, nc).Run(ctx) })
	slog.Info("コンプライアンスアラーターを開始しました")

	// ─── Session Management v2 ────────────────────────────────
	h.Session = handlers.NewSessionHandler(pool, tokenBlocklist)
	h.Session.PlatformTenantID = api.PlatformTenantID()

	// ─── Alert Suppression Rules (pattern-based) ─────────────

	// ─── Realtime Alert Correlation Engine (Task #379) ────────
	slog.Info("リアルタイム相関エンジンを開始しました")

	// ─── Network Anomaly Detection (Task #388) ────────────────
	slog.Info("ネットワーク異常検知スケジューラーを開始しました")

	// ─── Insider Threat Detection Scheduler (Task #396) ───────
	slog.Info("インサイダー脅威検知スケジューラーを開始しました")

	// ─── Password Policy Management pool-based (Task #432) ────
	h.PasswordPolicy = handlers.NewPasswordPolicyHandlerWithPool(pool)

	slog.Info("アラートダイジェストセンダーを開始しました")

	// REST の登録申請（Task #452）は 2026-12-10 に閉じた。登録は gRPC の
	// Enroll だけ（internal/api/enrollment_routes_closed_test.go）。

	// ─── ML-based Behavioral Analysis ────────────────────────
	mlEngine := ml.NewBehavioralEngine()
	safego.Loop("mlEngine.RunPeriodicTraining", func() { mlEngine.RunPeriodicTraining(ctx, 1*time.Hour) })
	h.MLAnalytics = ml.NewMLHandler(mlEngine)
	// /ml/ueba-scores は要求者のテナントのアラートから点数を作り直す。半減期は
	// detection と同じ環境変数で決める（違うと api と detection で点数がずれる）。
	uebaHalfLife := ml.DefaultUEBAHalfLife
	if hl := getEnvFloat("UEBA_RISK_HALF_LIFE_HOURS", 0); hl > 0 {
		uebaHalfLife = time.Duration(hl * float64(time.Hour))
	}
	h.MLAnalytics.SetUEBASource(detection.TenantUEBASource(alertStore.UEBARowsForTenant, uebaHalfLife))
	slog.Info("ML行動分析エンジンを開始しました")

	// ─── Behavioral Baseline Engine ───────────────────────────
	behavioralEngine := behavioral.NewEngine(pool)
	slog.Info("ベースラインエンジンを初期化しました")

	// ─── Ops Report ────────────────────────────────────────────
	h.OpsReport = handlers.NewOpsReportHandler(pool)
	h.OpsReport.PlatformTenantID = api.PlatformTenantID()

	// ─── Behavioral Baseline Rebuilder ───────────────────────
	safego.Loop("scheduler.BaselineRebuilder", func() { scheduler.NewBaselineRebuilder(pool, behavioralEngine).Run(ctx) })
	slog.Info("ベースライン再構築ワーカーを開始しました（6時間ごと）")

	// Auto-seed ML training data on first start so the Isolation Forest has a
	// baseline.  We delay briefly to let the server finish initialising.
	safego.Go("api.ml-initial-training", func() {
		// Wait for the server to finish initialising, respecting context cancellation.
		select {
		case <-time.After(2 * time.Second):
			mlEngine.UEBA.TrainOnProfiles()
		case <-ctx.Done():
			return
		}
	})

	// ─── Production Readiness: Health Probes ─────────────────
	h.Health = handlers.NewHealthHandler(pool, Version).WithBuildInfo(Commit, BuildDate)

	slog.Info("脅威インテリジェンスフィードマネージャーを開始しました")

	slog.Info("レポートジェネレーターハンドラーを初期化しました")

	slog.Info("エージェント設定プロファイルストアを初期化しました")

	slog.Info("セキュリティスコアカードスコアラーを初期化しました")

	// Multi-tenant management is wired through TenantHandler and
	// MultiTenantHandler, which read the `tenants` table every tenant_id
	// foreign key points at. The organization store that used to be here read a
	// parallel `organizations` table nothing referenced; migration 380 dropped
	// it along with its handler and routes.

	// Wire the audit recorder so every Claude API call lands in
	// ai_usage_logs (compliance series step 4, v1.3.9). Best-effort —
	// recorder failures don't break the user-visible AI flow.
	// Start the APPI §6 retention cleaner: deletes ai_usage_logs rows
	// older than 1 year. Runs daily; errors are logged, never fatal.

	slog.Info("GeoIPスレッドマップハンドラーを初期化しました")

	slog.Info("構造化監査ログ v2 を開始しました")

	slog.Info("Sigmaルール管理ハンドラーを初期化しました")

	slog.Info("SIEMウェブフックコネクターを初期化しました")

	slog.Info("エージェント自動アップデートマネージャーを初期化しました")

	// ─── Query Cache ──────────────────────────────────────────
	queryCache := cache.New(5 * time.Minute)
	slog.Info("クエリキャッシュを初期化しました")

	slog.Info("アラートウォッチリストを初期化しました")

	slog.Info("システム更新トラッキングハンドラーを初期化しました (poller は updater container)")

	// ─── License Expiry Notifier ──────────────────────────────
	slog.Info("ライセンス期限切れ通知スケジューラーを開始しました")

	slog.Info("課金猶予期間ワーカーを開始しました")

	slog.Info("課金猶予期間通知スケジューラーを開始しました")

	// ─── System Handler ───────────────────────────────────────
	h.System = handlers.NewSystemHandler(pool, queryCache, nc)
	slog.Info("システムハンドラーを初期化しました")

	slog.Info("ネットワーク分析ハンドラーを初期化しました")

	slog.Info("ユーザー管理ハンドラーを初期化しました")

	slog.Info("APIキーマネージャーを初期化しました")

	slog.Info("Webhookディスパッチャーハンドラーを初期化しました")

	slog.Info("設定バックアップマネージャーを初期化しました")

	slog.Info("メモリフォレンジックスハンドラーを初期化しました")

	slog.Info("クラウドランタイム保護ハンドラーを初期化しました")

	slog.Info("検知パフォーマンスメトリクスハンドラーを初期化しました")

	slog.Info("curate(段階有効化)ハンドラーを初期化しました")

	// ─── Mobile Threat Defense (MTD) verdict ingest ───────────
	slog.Info("モバイル脅威検知(MTD)verdict取り込みハンドラーを初期化しました")

	slog.Info("エンドポイントコンプライアンスチェッカーを初期化しました")

	slog.Info("準拠状況管理ハンドラーを初期化しました")

	slog.Info("プロセスツリーハンドラーを初期化しました")

	slog.Info("アタックタイムラインハンドラーを初期化しました")

	// ─── Migration 192: AD/LDAP Identity Integration ──────────
	slog.Info("IDアイデンティティ統合ハンドラーを初期化しました")

	slog.Info("スケジュールレポートスケジューラーを初期化しました")

	slog.Info("パブリック脅威インテリジェンスフィードの定期同期を開始しました")

	slog.Info("AI自動調査ハンドラーを初期化しました")

	slog.Info("コンプライアンス自動評価スケジューラーを起動しました（毎日 02:00 UTC）")

	// ─── M-3: Mobile Push Token ────────────────────────────────
	slog.Info("モバイルプッシュトークンハンドラーを初期化しました")

	slog.Info("Zero Trustエンジンを初期化しました")

	slog.Info("XDRエンジンを初期化しました")

	slog.Info("RBACハンドラーを初期化しました")

	slog.Info("アクセスレビューハンドラーを初期化しました")

	slog.Info("リスクレジスターハンドラーを初期化しました")

	slog.Info("自動化ワークフローハンドラーを初期化しました")

	slog.Info("フィード分析ハンドラーを初期化しました")

	slog.Info("インサイダー脅威ハンドラーを初期化しました")

	slog.Info("IoT/OTセキュリティハンドラーを初期化しました")

	slog.Info("ネットワーク異常ハンドラーを初期化しました")

	slog.Info("クラウドワークロードハンドラーを初期化しました")

	slog.Info("TIP統合ハンドラーを初期化しました")

	slog.Info("統合設定ハンドラーを初期化しました")

	slog.Info("DNSセキュリティハンドラーを初期化しました")

	slog.Info("クラウドセキュリティポスチャーハンドラーを初期化しました")

	slog.Info("ネットワークトラフィックハンドラーを初期化しました")

	slog.Info("FIMページハンドラーを初期化しました")

	slog.Info("ダークウェブ監視ハンドラーを初期化しました")

	slog.Info("ソフトウェア脆弱性ハンドラーを初期化しました")

	slog.Info("自動修復エンジンをハンドラーに登録しました")

	// ─── API Server ───────────────────────────────────────────

	// Free 版が同梱しない配線（公開版は wire_noncore.go を no-op に差し替える）
	h.WireNoncore(ctx, api.NoncoreDeps{
		EarlyRemediationEngine: earlyRemediationEngine,
		JwtSecret:              jwtSecret,
		MlEngine:               mlEngine,
		Gatekeeper:             gatekeeper,
		Pipeline:               pipeline,
		BuildDate:              BuildDate,
		Commit:                 Commit,
		Version:                Version,
		UpdateLatestVersion:    updateLatestVersion,
		AgentBinDir:            agentBinDir,
		AgentRules:             agentRulesHandler,
		Dispatcher:             dispatcher,
		UserPrefsStore:         userPrefsStore,
		DbURL:                  dbURL,
		TenantEncryptor:        tenantEncryptor,
		UserStore:              userStore,
		UserCache:              userCache,
		AuditStore:             auditStore,
		IssueToken:             authHandler.IssueToken,
		Mailer:                 mailer,
		FrontendURL:            frontendURL,
		ApiKeyStore:            apiKeyStore,
		NotifPrefStore:         notifPrefStore,
		EmailNotifier:          emailNotifier,
		BaseURL:                baseURL,
		SuppressionStore:       suppressionStore,
		QuarantineStore:        quarantineStore,
		IocStore:               iocStore,
		Commander:              commander,
		AlertStore:             alertStore,
		AgentStore:             agentStore,
		Db:                     db,
		AnthropicKey:           anthropicKey,
		Nc:                     nc,
		Pool:                   pool,
	})

	server := api.NewServer(h, wsHub, auditStore, pool, licenseMgr, apiKeyStore)

	slog.Info("REST API サーバーを起動中", "port", apiPort)

	// Graceful shutdown
	//
	// **以前はここで `cancel()` するだけだった。** それでは背景の仕事しか
	// 畳めず、本体は gin の `Run`（= `http.ListenAndServe`）に居座る。
	// docker は 10 秒、k8s は 30 秒待ってから SIGKILL するので、
	// **再起動のたびに猶予を使い切り、処理中の要求が途中で切られていた**。
	// 実測は internal/graceful/cancel_does_not_drain_test.go。
	//
	// 順番は「排水 → 背景を畳む」。先に cancel すると、まだ返していない
	// 要求が参照している最中の仕事を止めてしまう。
	srv := &http.Server{
		Addr:    ":" + apiPort,
		Handler: server.Handler(),
		// ヘッダを少しずつ送り続けて接続を占有する手（Slowloris）を塞ぐ。
		// ingestion / detection の metrics サーバと同じ値。
		ReadHeaderTimeout: 10 * time.Second,
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	stop := make(chan struct{})
	safego.Go("api.signal-handler", func() {
		<-sigCh
		slog.Info("シャットダウン中...")
		close(stop)
	})

	// ★**排水が終わってから戻る。** 素の ListenAndServe は Shutdown を呼んだ
	// 瞬間に戻るので、以前は main がすぐ抜けて、処理中の要求をプロセスごと
	// 切り、defer で閉じた DB プールに背景の仕事が触っていた（closed pool）。
	// docker の既定の猶予は 10 秒なので、排水はその内側の 8 秒で切る。
	// WebSocket は Hijack 済みで Shutdown の待ち対象に入らない。
	// 配分（docker の既定の猶予 10 秒の内側）: 排水は最長 5 秒、うち 2 秒を
	// 過ぎても返らない要求（SSE）は ctx を取り消して抜けさせる。そのあと
	// 背景を畳み、終了時の保存を最長 3 秒待つ。
	if err := graceful.ServeUntilDrained(srv, stop, graceful.Drain{
		Timeout: 5 * time.Second, StreamGrace: 2 * time.Second, Final: 3 * time.Second,
	}, cancel, &finalFlush); err != nil {
		slog.Error("REST APIサーバーエラー", "error", err)
		os.Exit(1)
	}

	slog.Info("REST APIサーバーを停止しました")
}

func mustEnv(key string) string {
	v := os.Getenv(key)
	if v == "" {
		slog.Error("環境変数が設定されていません", "key", key)
		os.Exit(1)
	}
	return v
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
		return fallback
	}
	return n
}

// getEnvFloat reads a non-negative float env var, returning fallback when unset
// or invalid. cmd/detection に同じものがある（UEBA_RISK_HALF_LIFE_HOURS を両方が
// 同じ読み方で読むため）。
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
