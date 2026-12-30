// EDR Platform - gRPC Ingestion Server
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/edr-platform/server/internal/casigner"
	"github.com/edr-platform/server/internal/config"
	"github.com/edr-platform/server/internal/health"
	"github.com/edr-platform/server/internal/ingestion"
	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/natsstream"
	"github.com/edr-platform/server/internal/safego"
	"github.com/edr-platform/server/internal/store"
	"github.com/edr-platform/server/internal/telemetry"
	"github.com/google/uuid"
	"github.com/nats-io/nats.go"
	"google.golang.org/grpc/credentials"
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

	// ─── OpenTelemetry Tracing ────────────────────────────────
	if shutdown, err := telemetry.InitTracer(ctx, "edr-ingestion"); err != nil {
		slog.Warn("トレーサーの初期化に失敗しました", "error", err)
	} else {
		defer shutdown(ctx)
	}
	if shutdownMetrics, err := telemetry.InitMetrics(ctx, "edr-ingestion"); err != nil {
		slog.Warn("メトリクスプロバイダーの初期化に失敗しました", "error", err)
	} else {
		defer shutdownMetrics(ctx)
	}

	// ─── Config ───────────────────────────────────────────────
	natsURL := getEnv("NATS_URL", "nats://localhost:4222")
	grpcPort := getEnv("GRPC_PORT", "9090")

	// ─── TLS (mTLS for agent communication) ───────────────────
	var creds credentials.TransportCredentials
	// 読み方は api と共通（config.IngestionTLS）。値の無い既存の配備は
	// compose が legacy-unset を渡し、ここで警告して平文を続ける（台帳 P1-13）。
	tlsMode, err := config.IngestionTLS("TLS_ENABLED")
	if err != nil {
		// 読めない値を平文として扱わない（以前は "true" 以外がすべて平文だった）。
		slog.Error("TLS_ENABLED を読めません", "error", err)
		os.Exit(1)
	}
	tlsEnabled := tlsMode.Enabled()
	// 署名は api の署名口に依頼する（CA の秘密鍵はこのコンテナに無い）。
	signer := casigner.NewClientFromEnv()
	switch tlsMode {
	case config.IngestionTLSOn:
		tlsCfg, err := ingestionTLSConfig(ctx, signer)
		if err != nil {
			slog.Error("TLSの設定に失敗しました", "error", err)
			os.Exit(1)
		}
		creds = credentials.NewTLS(tlsCfg)
		slog.Info("mTLS有効（Enroll 以外はクライアント証明書必須）")
	case config.IngestionTLSOffExplicit:
		// **これは「設定していない」ではなく「誰でもどの端末にもなれる」。**
		// 平文では Enroll 以外のクライアント証明書の検査が丸ごと止まり、
		// 端末は本文の x-agent-id で名乗る。9091 に届く者は、他の端末の
		// ハートビートもイベントも送れる。
		slog.Warn("TLS無効（INGESTION_TLS_ENABLED=false を明示） — 平文gRPC。" +
			"**9091 に届く者は誰でも、どの端末にもなれます**。" +
			"移行手順: docs/ops/エージェントのmTLS移行手順.md")
	default:
		// `.env` に INGESTION_TLS_ENABLED が無い既存の配備。新しい配備の既定は
		// mTLS だが、ここで mTLS に倒すと CA を持たない全端末が切れるので、
		// 互換のため平文を続ける（台帳 P1-13）。
		//
		// ★**この互換は次のメジャー版で外す**（利用者の判断、2026-12-07）。外した後は
		// 未設定なら起動しない。いまのうちに .env へ true か false を書かせるため、
		// 警告でそれを予告する。
		slog.Warn("INGESTION_TLS_ENABLED が .env にありません。既存の配備を切らないため平文gRPCで起動しました。" +
			"**9091 に届く者は誰でも、どの端末にもなれます**。" +
			"★次のメジャー版から、未設定のままでは ingestion は起動しません。" +
			"いまのうちに .env へ書いてください: mTLS へ移すなら docs/ops/エージェントのmTLS移行手順.md、" +
			"平文のまま運用するなら INGESTION_TLS_ENABLED=false")
	}
	// **必ず入れる。** 入れないと「平文」と「まだ起動していない」が
	// 区別できない（系列が無い ≠ 健全）。
	if tlsEnabled {
		metrics.IngestionMTLSEnabled.Set(1)
	} else {
		metrics.IngestionMTLSEnabled.Set(0)
	}

	// ─── Database ─────────────────────────────────────────────
	// 取り込みは全テナントの端末からイベントを受けるので、**全テナントを
	// 名乗ります**（migration 450）。以前は「app.tenant_id を張らないので
	// エスケープ節が通す」形でした —— **設定し忘れと同じ形**だったので、
	// 名乗る側に変えています。挙動は変わりません（抜け道はまだ残って
	// います）。
	ctx = store.WithSystemAccess(ctx)
	// 繋ぐ先は ingestionDatabaseURL（dburl.go）: INGEST_DATABASE_URL があれば
	// 専用の最小権限ロール edr_ingest（migration 560）。所有者の資格情報は要らない。
	appDBURL, err := ingestionDatabaseURL(ctx)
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

	// ─── NATS ─────────────────────────────────────────────────
	nc, err := nats.Connect(natsURL, append(natsstream.AuthOptions("ingestion"),
		nats.ReconnectWait(5*time.Second),
		nats.MaxReconnects(-1),
	)...)
	if err != nil {
		slog.Error("NATS接続に失敗しました", "error", err)
		os.Exit(1)
	}
	defer nc.Close()

	// ─── JetStream streams ────────────────────────────────────
	// ストリームを作るのは api だけ（deploy/nats/auth.conf。ingestion の資格には
	// $JS.API.STREAM.CREATE／UPDATE が無い）。ここでは在るのを待つ。
	// 待ちきれなくても止めない（以前の Ensure の失敗と同じく、素の NATS へ落ちる）。
	awaitCtx, awaitCancel := context.WithTimeout(context.Background(), 5*time.Minute)
	if err := natsstream.Await(awaitCtx, nc, 5*time.Second); err != nil {
		slog.Warn("JetStreamストリームがそろいませんでした（素の NATS で続けます）", "error", err)
	}
	awaitCancel()

	// ─── 端末へのコマンドの送り箱（見直し B11）─────────────────
	// 以前はメモリのキューで、ingestion の再起動と stream.Send の失敗で
	// コマンドが黙って消えた。いまは DB（agent_command_queue）に置き、
	// 中継は書けてから JetStream に Ack する。
	dispatcher := ingestion.NewDBCommandQueue(db.Pool(), commandTTLFromEnv())
	pruneCtx, pruneCancel := context.WithCancel(context.Background())
	defer pruneCancel()
	safego.Go("ingestion.commandQueue.prune", func() { dispatcher.RunPrune(pruneCtx, time.Minute) })

	// ─── NATS → 送り箱の中継 ──────────────────────────────────
	// API server publishes commands to NATS; relay them into the outbox
	// so the gRPC streaming handler can deliver them to connected agents.
	startNATSCommandBridge(nc, dispatcher)

	// ─── Ingestion Server ─────────────────────────────────────
	agentStore := store.NewAgentStore(db)
	server := ingestion.NewServer(&agentStoreAdapter{AgentStore: agentStore, signer: signer}, db.Pool(), nc, dispatcher, creds)
	server.SetRequireClientCert(tlsEnabled)

	// 隔離中も到達させるアドレス。proto の allow_ips は最初からあったが、
	// **サーバがここを一度も詰めていなかった**ので、隔離された端末から届くのは
	// EDR サーバとループバックだけだった。踏み台や DC を残す手段が運用側に無い。
	//
	// 起動時に弾く。受け側の agent も解釈できない項目は落としてログに出すが、
	// それが読まれるのは端末が隔離されたあとで、そのときには「除外したはずの
	// セグメントが遮断されている」状態になっている。隔離は外から取り消せない。
	allowIPs, rejected := ingestion.ParseAllowIPs(os.Getenv("ISOLATION_ALLOW_IPS"))
	for _, r := range rejected {
		// **警告で済ませて続行する。** ここで停止すると、1 行の書き間違いで
		// ingestion が上がらなくなり、隔離どころかイベントの受け口ごと落ちる。
		// ただし黙って捨てはしない —— 捨てられた項目は「除外したはずの
		// セグメントが遮断される」として現れ、隔離を解くまで気づけない。
		slog.Error("ISOLATION_ALLOW_IPS に解釈できない項目があります。この項目は許可されません",
			"entry", r)
	}
	if len(allowIPs) > 0 {
		slog.Info("隔離中も到達を許可するアドレスを読み込みました",
			"件数", len(allowIPs), "対象", allowIPs)
	} else {
		// 空が既定であることを起動ログに残す。「設定したのに効かない」と
		// 「そもそも配られていない」を、あとから切り分けられるようにする
		// （compose が env を渡していなかったために検査が丸ごと素通りした
		// 前例がある）。
		slog.Info("ISOLATION_ALLOW_IPS は未設定です。隔離中の到達先は EDR サーバとループバックのみになります")
	}
	server.SetIsolationAllowIPs(allowIPs)

	// アンインストール保護の材料を gRPC のハートビート応答にも載せる。
	//
	// HTTP 側 (agents_handler) だけに載せると、`FallbackSender` が gRPC を
	// 先に試す以上、gRPC が生きている通常時に端末へ届きません。検証は
	// 通信が切れた状態でも走るため、必要になってから取りに行くことは
	// できず、事前に置いてあることが前提の機能です。
	guardStore := store.NewUninstallProtectionStore(db.Pool())
	server.SetUninstallGuardProvider(func(ctx context.Context, agentID string) map[string]any {
		var tenantID string
		if err := db.Pool().QueryRow(ctx,
			`SELECT COALESCE(tenant_id::text, '') FROM agents WHERE id = $1::uuid`,
			agentID).Scan(&tenantID); err != nil {
			slog.Warn("[uninstall] 端末のテナントを引けませんでした（今回は送出せず継続）",
				"agent", agentID, "error", err)
			return nil
		}
		if tenantID == "" {
			return nil
		}
		// 引いたテナントを ctx に載せます。**載せないと PrepareConn は
		// `app.tenant_id` を張りません。** uninstall_guards の RLS からは
		// 「未設定なら全テナント可」の抜け道を落としたので (migration 446)、
		// 張らないままだとこの取得は 0 件になります。
		ctx = context.WithValue(ctx, store.TenantContextKey{}, tenantID)
		g, err := guardStore.GetGuard(ctx, tenantID)
		if errors.Is(err, store.ErrNoUninstallGuard) {
			// パスワード未設定。送るものが無いだけで、異常ではない。
			return nil
		}
		if err != nil {
			// **「設定が無い」と「引けなかった」を同じ nil に潰さない。**
			// 送出しないのは同じだが、こちらは記録が要る。端末は手持ちの
			// 設定を保持するので、保護が外れることはない。
			slog.Warn("[uninstall] 保護設定を引けませんでした（今回は送出せず継続）",
				"agent", agentID, "error", err)
			return nil
		}
		return map[string]any{
			"version":    g.Version,
			"algorithm":  g.Algorithm,
			"iterations": g.Iterations,
			"salt":       g.SaltB64,
			"digest":     g.DigestB64,
			"updated_at": g.UpdatedAt,
		}
	})

	addr := ":" + grpcPort

	// Graceful shutdown
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	safego.Go("ingestion.signal-handler", func() {
		<-sigCh
		slog.Info("シャットダウン中...")
		cancel()
	})

	// Metrics HTTP server on :8082
	go func() {
		mux := http.NewServeMux()
		mux.HandleFunc("/metrics", metrics.Handler())
		// Liveness (process alive) vs readiness (DB + NATS reachable). /health stays
		// a liveness alias for backward compatibility with existing healthchecks.
		mux.HandleFunc("/health", health.LivenessHandler())
		mux.HandleFunc("/healthz", health.LivenessHandler())
		mux.HandleFunc("/readyz", health.ReadinessHandler(db.Pool(), nc))
		metricsPort := getEnv("METRICS_PORT", "8082")
		// ListenAndServe のままだと読み取りに時間制限が無く、ヘッダを少しずつ
		// 送り続けるだけで接続を占有できる (Slowloris)。
		srv := &http.Server{
			Addr:              ":" + metricsPort,
			Handler:           mux,
			ReadHeaderTimeout: 10 * time.Second,
		}
		// ctx が終わったら排水する。**goroutine の中で ListenAndServe を
		// 呼びっぱなしにすると、本体が止まってもこの口だけ生き残る。**
		safego.Go("ingestion.metrics-shutdown", func() {
			<-ctx.Done()
			shutdownCtx, stop := context.WithTimeout(context.Background(), 5*time.Second)
			defer stop()
			_ = srv.Shutdown(shutdownCtx)
		})
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Warn("メトリクスサーバーエラー", "error", err)
		}
	}()

	slog.Info("gRPC Ingestionサーバーを起動中", "addr", addr,
		"version", Version, "commit", Commit, "build_date", BuildDate)
	if err := server.ListenAndServe(ctx, addr); err != nil {
		slog.Error("Ingestionサーバーエラー", "error", err)
		os.Exit(1)
	}
}

// commandEnqueuer は中継が使う送り箱の口。試験で積まれたコマンドを読めるように、
// インタフェースにしてある。
type commandEnqueuer = ingestion.CommandEnqueuer

// commandTTLFromEnv は応答操作の寿命（INGESTION_COMMAND_TTL、既定 15 分）。
//
// **api の RESPONSE_ACTION_TIMEOUT を変えたら、これも同じ値にする。** 長いと、
// 記録が timeout に畳まれた後で端末が実行し、画面と端末が食い違う。
func commandTTLFromEnv() time.Duration {
	v := getEnv("INGESTION_COMMAND_TTL", "")
	if v == "" {
		return ingestion.DefaultCommandTTL
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		slog.Warn("INGESTION_COMMAND_TTL を読めません（既定を使います）", "value", v, "default", ingestion.DefaultCommandTTL)
		return ingestion.DefaultCommandTTL
	}
	return d
}

// jetStreamCommandID は、payload に command_id が無いコマンドの ID を
// JetStream の通から決める。
//
// **乱数にしない。** 中継は送り箱に書いてから Ack するので、Ack が届かなかった
// 通は JetStream が送り直す。そのたびに乱数の ID を振ると、同じコマンドが
// 別の ID で 2 件積まれ、端末で 2 回実行される（kill_process なら 2 回撃つ）。
// 同じ通からは同じ ID を作れば、送り箱の主キーが 2 件目を落とす。
func jetStreamCommandID(msg *nats.Msg) string {
	md, err := msg.Metadata()
	if err != nil || md == nil {
		return ""
	}
	key := fmt.Sprintf("%s\x00%d\x00%d\x00%s", md.Stream, md.Sequence.Stream, md.Timestamp.UnixNano(), msg.Subject)
	return uuid.NewSHA1(commandIDNamespace, []byte(key)).String()
}

// commandIDNamespace は jetStreamCommandID の名前空間（固定の乱数）。
var commandIDNamespace = uuid.MustParse("6f1c2b0e-8c4f-4d0a-9b8e-b11c0a11d0e5")

// relayCommandID は端末へ送るコマンドの ID を決める。
//
// api が採番した command_id（response_actions.id）があればそれを使う。端末は
// 受け取った ID をそのまま CommandAck に入れて返すので（agent の
// response.Executor）、ingestion の applyCommandAcks がその ID で記録の行を
// 閉じられる。
//
// 空なら（自動対応のように記録を持たない経路）一意な ID を作る。**件名から
// 作らない** —— 件名は端末と種別しか含まないので、同じ端末への同じ種別の
// コマンドが全部同じ ID になり、端末側でも区別できなくなる。
func relayCommandID(fromPayload, fromMessage string) string {
	if fromPayload != "" {
		return fromPayload
	}
	if fromMessage != "" {
		return fromMessage
	}
	return uuid.NewString()
}

// relayNATSCommand は API が publish した 1 件のコマンドを、端末向けの
// 送り箱へ積む。
//
// **返す error は「送り箱に書けなかった」だけ。** 呼び手（JetStream の購読）は
// nil なら Ack、error なら Nak して送り直させる。中継できない通（種別の case が
// 無い・壊れている・送り箱が形で断った）は数えて残し、nil を返す —— Nak すると
// JetStream が永久に送り直し続ける。
//
// msgID は payload に command_id が無いときの ID（jetStreamCommandID）。空なら
// 乱数（素の NATS の経路。送り直しが無いので重ならない）。
func relayNATSCommand(d commandEnqueuer, subject string, data []byte, msgID string) error {
	type cmdPayload struct {
		AgentID string `json:"agent_id"`
		// CommandID は API 側が採番した response_actions.id。
		// これをそのまま ServerCommand.command_id として使うことで、
		// エージェントが返す ack を監査記録の行に対応付けられる。
		// 空なら relayCommandID が一意な ID を作る（自動対応の経路）。
		CommandID string   `json:"command_id"`
		Reason    string   `json:"reason"`
		AlertID   string   `json:"alert_id"`
		PID       uint32   `json:"pid"`
		Path      string   `json:"path"`
		AllowIPs  []string `json:"allow_ips"`
	}

	// Subject format: commands.{agentID}.{type}
	parts := strings.SplitN(subject, ".", 3)
	if len(parts) != 3 {
		ingestion.NoteCommandQueue(ingestion.CommandQueueRelayDropped)
		slog.Warn("NATS bridge: 件名の形が違うコマンドを落としました", "subject", subject)
		return nil
	}
	agentID := parts[1]
	cmdType := parts[2]

	var p cmdPayload
	_ = json.Unmarshal(data, &p)

	// **端末へのコマンドの ID は payload の command_id。** 空なら一意な ID を
	// 作る（relayCommandID）。以前は `"nats-"+subject` に置き換えていたので、
	// 記録の行（response_actions.id）と ACK が結び付かず、手動の操作は必ず
	// 期限切れ、ロールバックは永久に未復元に見えていた（2026-12-18 の見直し A4）。
	id := relayCommandID(p.CommandID, msgID)

	var err error
	switch cmdType {
	case "isolate":
		payload, _ := json.Marshal(map[string]interface{}{
			"reason":      p.Reason,
			"alert_id":    p.AlertID,
			"allowed_ips": p.AllowIPs,
		})
		err = d.Enqueue(agentID, &ingestion.Command{
			ID:       id,
			Type:     "isolate",
			Payload:  payload,
			IssuedAt: time.Now(),
		})
	case "unisolate":
		payload, _ := json.Marshal(map[string]interface{}{"reason": p.Reason})
		err = d.Enqueue(agentID, &ingestion.Command{
			ID:       id,
			Type:     "unisolate",
			Payload:  payload,
			IssuedAt: time.Now(),
		})
	case "kill_process":
		// ★ **サーバが端末へ出すプロセス終了は、発行元にかかわらずここを通る**
		// （手動の /kill-process・AI トリアージ・自動修復ルール）。そして
		// **response_actions に行が残るのは手動の経路だけ**である ——
		// CommandStore.KillProcess と remediation は NATS へ publish するだけで
		// 記録を書かない。
		//
		// 2026-09-24 の嵐（検証端末でウォッチドッグが約 6 秒周期で殺された）で
		// 「サーバが kill を出したか」を確かめようとしても、監査表には AI 由来の
		// kill が 1 件も出ない。**出ないことは、出していないことではない。**
		// ここで 1 行残せば、`docker logs kizashi-ingestion | grep kill_process`
		// で経路を問わず全件が見える。reason に発行元が出る（AI トリアージは
		// 「AI分析によるプロセス終了」で始まる）。
		slog.Warn("端末へプロセス終了を指示します",
			"agent_id", agentID, "pid", p.PID, "reason", p.Reason, "command_id", p.CommandID)
		payload, _ := json.Marshal(map[string]interface{}{"pid": p.PID, "reason": p.Reason})
		err = d.Enqueue(agentID, &ingestion.Command{
			ID:       id,
			Type:     "kill_process",
			Payload:  payload,
			IssuedAt: time.Now(),
		})
	case "quarantine_file":
		payload, _ := json.Marshal(map[string]interface{}{"path": p.Path, "alert_id": p.AlertID})
		err = d.Enqueue(agentID, &ingestion.Command{
			ID:       id,
			Type:     "quarantine_file",
			Payload:  payload,
			IssuedAt: time.Now(),
		})
	case "restore_file":
		var rp struct {
			QuarantineID string `json:"quarantine_id"`
			RestorePath  string `json:"restore_path"`
		}
		_ = json.Unmarshal(data, &rp)
		payload, _ := json.Marshal(map[string]interface{}{"quarantine_id": rp.QuarantineID, "restore_path": rp.RestorePath})
		err = d.Enqueue(agentID, &ingestion.Command{
			ID:       id,
			Type:     "restore_file",
			Payload:  payload,
			IssuedAt: time.Now(),
		})
	case "scan":
		var sp struct {
			ScanType string `json:"scan_type"`
			Target   string `json:"target"`
		}
		_ = json.Unmarshal(data, &sp)
		if sp.ScanType == "" {
			sp.ScanType = "full"
		}
		payload, _ := json.Marshal(map[string]interface{}{"scan_type": sp.ScanType, "target": sp.Target})
		err = d.Enqueue(agentID, &ingestion.Command{
			ID:       id,
			Type:     "scan",
			Payload:  payload,
			IssuedAt: time.Now(),
		})
	case "cert_renew":
		var rp struct {
			RenewalToken string `json:"renewal_token"`
		}
		_ = json.Unmarshal(data, &rp)
		payload, _ := json.Marshal(map[string]interface{}{
			"type":          "cert_renew",
			"renewal_token": rp.RenewalToken,
		})
		err = d.Enqueue(agentID, &ingestion.Command{
			ID:       id,
			Type:     "cert_renew",
			Payload:  payload,
			IssuedAt: time.Now(),
		})
	case "live_response_start":
		// Forward the raw payload ({"type":"live_response","session_id":...,
		// "token":...,"callback_url":...}); commandToProto carries it to the
		// agent as a CollectArtifact(type=LOGS) command. Without this case the
		// bridge silently dropped live-response starts and commands stayed
		// pending forever (no command ever reached the agent).
		err = d.Enqueue(agentID, &ingestion.Command{
			ID:       id,
			Type:     "live_response_start",
			Payload:  data,
			IssuedAt: time.Now(),
		})
	case "apply_policy":
		// **生の payload をそのまま運ぶ。** commandToProto が
		// CollectArtifact.Target に丸ごと載せ、エージェントは
		// `policy_id` の有無で apply_policy だと見分ける
		// （agent/internal/transport/grpc_client.go）。ここで
		// 詰め直すと policy_id が落ち、端末は汎用の artifact 収集と
		// 見なして捨てる。
		//
		// ここに case が無いあいだ、**ポリシー配布はどの端末にも
		// 届いていなかった。** switch に default が無かったので
		// `relayed command` とだけ記録され、外からは成功に見えた。
		err = d.Enqueue(agentID, &ingestion.Command{
			ID:       id,
			Type:     "apply_policy",
			Payload:  data,
			IssuedAt: time.Now(),
		})
	case "forensics_job":
		// api の /forensics/jobs が出す {"type":"forensics_job","job_id",...}。
		// **command_id をジョブの ID にする** —— 端末は結果を CommandAck で
		// 返し、ingestion はその id でジョブを引いて結果を書く
		// （Server.applyCommandAcks）。ここに case が無いあいだ、ジョブは
		// 端末へ届いていなかった（api も別の件名に出していた）。
		var fj struct {
			JobID string `json:"job_id"`
		}
		if jerr := json.Unmarshal(data, &fj); jerr != nil || fj.JobID == "" {
			ingestion.NoteCommandQueue(ingestion.CommandQueueRelayDropped)
			slog.Warn("NATS bridge: forensics_job に job_id がありません（落とします）", "subject", subject)
			return nil
		}
		err = d.Enqueue(agentID, &ingestion.Command{
			ID:       fj.JobID,
			Type:     "forensics_job",
			Payload:  data,
			IssuedAt: time.Now(),
		})
	case "rules_available":
		// 新しいルールバンドルが公開されたことだけを伝える。本文は
		// 載せない —— 端末は版を見て、違えば自分で引きに行く
		// （docs/design/ルール配布設計.md 3-3-1）。
		err = d.Enqueue(agentID, &ingestion.Command{
			ID:       id,
			Type:     "rules_available",
			Payload:  data,
			IssuedAt: time.Now(),
		})
	default:
		// **落としたことを「中継した」と書かない。**
		//
		// ここには default がなく、知らない種別は err が nil のまま
		// 下へ抜けて `relayed command` と記録されていました。**実際には
		// 誰にも届いていないのに、ログだけが成功を示します。**
		// `apply_policy` が実際にこれで、case も購読対象も無いまま
		// 「中継した」と出ていました（ポリシー配布が端末に届かない）。
		ingestion.NoteCommandQueue(ingestion.CommandQueueRelayDropped)
		slog.Warn("NATS bridge: 中継先の無いコマンドを落としました"+
			"（この種別の case がありません。端末には届きません）",
			"subject", subject, "agent", agentID, "type", cmdType)
		return nil
	}
	if errors.Is(err, ingestion.ErrCommandRejected) {
		ingestion.NoteCommandQueue(ingestion.CommandQueueRelayDropped)
		slog.Warn("NATS bridge: 送り箱が受け付けないコマンドを落としました（端末には届きません）",
			"subject", subject, "agent", agentID, "type", cmdType, "error", err)
		return nil
	}
	if err != nil {
		ingestion.NoteCommandQueue(ingestion.CommandQueueRelayRetry)
		slog.Warn("NATS bridge: 送り箱に書けませんでした（書けるまで後ろの通ごと待ちます）", "subject", subject, "error", err)
		return err
	}
	slog.Info("NATS bridge: relayed command", "agent", agentID, "type", cmdType, "command_id", id)
	return nil
}

// relayRetryFirst／relayRetryMax は、送り箱に書けなかった通を書き直すまでの間。
const (
	relayRetryFirst = 500 * time.Millisecond
	relayRetryMax   = 10 * time.Second
)

// relayUntilWritten は 1 通を送り箱に書けるまで書き直し、書けてから Ack する
// （見直し B11）。以前は積んだ時点（メモリ）で Ack していたので、ingestion が
// 落ちると JetStream にも送り箱にも残らなかった。
//
// ★**Nak して JetStream に送り直させない。** Nak の間に後ろの通が先に書かれ、
// isolate が書けずに待つ間に unisolate が書かれて送られると、書き直した
// isolate が後から届いて**端末が隔離されたまま**になる（Codex の指摘）。
// 購読のコールバックは 1 通ずつ順に呼ばれるので、ここで待てば後ろの通も待つ。
// 送り箱が書けない間は、どのみち端末へは何も送れない。
//
// 待つ間は InProgress で JetStream の AckWait を延ばす（延ばさないと同じ通が
// 送り直され、後ろに並ぶ）。wait が false を返したら（停止中）Ack せずに戻る ——
// 通は JetStream に残り、次に起動した ingestion が書く。
func relayUntilWritten(msg jsAcker, relay func() error, wait func(time.Duration) bool) {
	delay := relayRetryFirst
	for {
		err := relay()
		if err == nil {
			if aerr := msg.Ack(); aerr != nil {
				// 送り箱には書けている。送り直されても主キーが 2 件目を落とす。
				slog.Warn("NATS JetStream ACK失敗", "error", aerr)
			}
			return
		}
		if perr := msg.InProgress(); perr != nil {
			slog.Warn("NATS JetStream の AckWait を延ばせませんでした（同じ通が送り直され得ます）", "error", perr)
		}
		if !wait(delay) {
			return
		}
		if delay *= 2; delay > relayRetryMax {
			delay = relayRetryMax
		}
	}
}

// jsAcker は *nats.Msg の Ack／InProgress の部分（試験で差し替える）。
type jsAcker interface {
	Ack(opts ...nats.AckOpt) error
	InProgress(opts ...nats.AckOpt) error
}

func sleepFor(d time.Duration) bool { time.Sleep(d); return true }

// startNATSCommandBridge subscribes to command subjects published by the API
// server and relays them into the in-memory dispatcher so the gRPC streaming
// handler can deliver them to the connected agent.
//
// Uses JetStream durable push consumer so commands published while this server
// was down are re-delivered on restart. Falls back to plain NATS if JetStream
// is unavailable.
func startNATSCommandBridge(nc *nats.Conn, d commandEnqueuer) {

	// Attempt JetStream durable push consumer first.
	// The COMMANDS stream (subjects: commands.>) is created by EnsureStreams.
	// Using Durable + AckExplicit means commands survive ingestion server restarts:
	// unacked messages are re-delivered when the consumer reconnects.
	js, err := nc.JetStream()
	if err == nil {
		_, subErr := js.Subscribe("commands.>",
			safego.Callback("ingestion.nats:commands.>", func(msg *nats.Msg) {
				id := jetStreamCommandID(msg)
				relayUntilWritten(msg, func() error {
					return relayNATSCommand(d, msg.Subject, msg.Data, id)
				}, sleepFor)
			}),
			nats.Durable("ingestion-bridge"),
			nats.AckExplicit(),
			// **ManualAck が無いと、nats.go はコールバックの後に自分で Ack する**
			// （js.go の `ocb(m); m.Ack()`）。コールバックは safego.Callback で
			// 回復されて普通に戻るので、relay の途中で panic したコマンドまで
			// Ack され、再配送されずに消える。Ack は上の明示の 1 回だけにする。
			nats.ManualAck(),
			nats.DeliverAll(),
		)
		if subErr == nil {
			slog.Info("NATS JetStream command bridge 起動 (durable=ingestion-bridge)")
			return
		}
		slog.Warn("JetStream subscribe失敗 — プレーンNATSへフォールバック", "error", subErr)
	} else {
		slog.Warn("JetStream利用不可 — プレーンNATSへフォールバック", "error", err)
	}

	// Fallback: plain NATS subscriptions (volatile — commands lost on restart).
	subjects := []string{
		"commands.*.isolate",
		"commands.*.unisolate",
		"commands.*.kill_process",
		"commands.*.quarantine_file",
		"commands.*.restore_file",
		"commands.*.scan",
		"commands.*.cert_renew",
		"commands.*.live_response_start",
		"commands.*.rules_available",
		"commands.*.apply_policy",
		"commands.*.forensics_job",
	}
	for _, subj := range subjects {
		subj := subj
		if _, err := nc.Subscribe(subj, safego.Callback("ingestion.nats:commands.*", func(msg *nats.Msg) {
			// 素の NATS には送り直しが無い。書けなければ消える（Warn と relay_retry に残る）。
			_ = relayNATSCommand(d, msg.Subject, msg.Data, "")
		})); err != nil {
			slog.Warn("NATS bridge: subscribe failed", "subject", subj, "error", err)
		}
	}
	slog.Info("NATS command bridge 起動 (プレーンNATS fallback)")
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

// 欠落の累計の基準を DB に置く（ingestion が複数台でも 1 つの基準から差分を取る）。
// adapter がこれを満たさなくなると、handler は黙ってメモリの基準へ落ちるので、
// ここでコンパイルを止める。
var _ ingestion.LossBaseline = (*agentStoreAdapter)(nil)
