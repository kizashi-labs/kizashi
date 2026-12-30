// Package ingestion implements the gRPC ingestion service.
// Agents connect here to stream events and receive server commands.
package ingestion

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/safego"
	"io"
	"log/slog"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	v1 "github.com/edr-platform/proto/agent/v1"
	"github.com/edr-platform/server/internal/casigner"
	"github.com/edr-platform/server/internal/license"
	"github.com/edr-platform/server/internal/redact"
	"github.com/edr-platform/server/internal/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// keepalivePingID is the command_id stamped on the downstream keepalive frame the
// EventStream loop sends every tick. The frame carries no command oneof, so the
// agent treats it as liveness-only (convertServerCommand returns nil) and runs its
// receive watchdog off it. It is cosmetic on the wire — the agent discriminates a
// keepalive by the absent oneof, not this string — but makes pcaps/logs legible.
const keepalivePingID = "__edr_keepalive__"

// batchAckMDKey は受領通知（B13）の合意に使うキー。agent がストリームを開く
// ときにメタデータで求め、サーバは応答ヘッダに同じキーを載せて「返す」と
// 知らせる。求めない agent（古い版）には、ヘッダも累計数も出さない。
const batchAckMDKey = "x-edr-batch-ack"

// wantsBatchAck は agent が受領通知を求めたかを読む。
func wantsBatchAck(ctx context.Context) bool {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return false
	}
	v := md.Get(batchAckMDKey)
	return len(v) > 0 && v[0] == "1"
}

// Server implements the gRPC IngestionService.
// It embeds UnimplementedIngestionServiceServer for forward compatibility.
type Server struct {
	v1.UnimplementedIngestionServiceServer
	store AgentStore
	pool  *pgxpool.Pool // for writing events to the events table
	nats  *nats.Conn
	js    nats.JetStreamContext // JetStream for persistent event publishing
	// commander は端末へのコマンドの送り箱（本番は DBCommandQueue。見直し B11）。
	commander CommandQueue
	tlsCreds  credentials.TransportCredentials
	// requireClientCert: every RPC but Enroll must present a verified client
	// certificate whose CN is the agent it speaks for. See client_auth.go.
	requireClientCert bool

	// hostname cache: agentID → hostname (populated on Enroll/EventStream)
	hostnames sync.Map

	// shutdown is closed by ListenAndServe when the server is stopping, so
	// long-lived EventStream handlers return promptly and GracefulStop can drain.
	shutdown chan struct{}

	// uninstallGuard supplies the tenant's uninstall-password material for the
	// heartbeat reply, or nil when none is configured.
	//
	// **HTTP だけに載せると、この機能は本番では動きません。**
	// `FallbackSender` は gRPC を先に試すので、gRPC が生きている通常時
	// （つまりほぼ全ての端末）に HTTP の応答は使われません。保護設定は
	// 「必要になる前に端末に置いてある」ことが前提で、アンインストールの
	// 検証は通信が切れた状態でも走ります —— そのとき取りに行く機会は
	// ありません。両方の経路で運びます（transport_parity_test.go）。
	uninstallGuard func(ctx context.Context, agentID string) map[string]any

	// losses は端末の欠落の累計から差分を取る（events_dropped_md.go）。
	// 初回の Heartbeat で作る。
	lossesOnce sync.Once
	losses     *fleetLossTracker

	// enrollGate bounds Enroll (enroll_limit.go). nil means unbounded; NewServer
	// always sets it.
	enrollGate *enrollGate

	// isolationAllowIPs は隔離中も到達させるアドレス（ISOLATION_ALLOW_IPS）。
	//
	// **これが空だと、隔離された端末から届くのは EDR サーバとループバックだけ。**
	// DNS も DC も踏み台も切れる。それが隔離の意図ではある一方、proto の
	// allow_ips は最初から "additional IPs to allow (override)" として存在し、
	// **誰も詰めていなかった**ため、運用側に踏み台を残す手段が無かった。
	//
	// 送出時に載せる。コマンドの payload ではなく配備の性質（どのセグメントを
	// 生かすか）なので、投入経路ごとに書かせると必ず書き忘れた経路ができる。
	isolationAllowIPs []string

	// tenants は agentID → その端末が属するテナント（migration 468/469）。
	//
	// **既定値に任せてはいけない。** `events.tenant_id` の DEFAULT は
	// `app.tenant_id` から取るが、取り込みは全テナントの端末を受けるので
	// `'system'` を名乗っている（systemAccessUnaryInterceptor）。既定に
	// 落ちると **どのテナントの端末のイベントも既定テナントに入る**。
	// 端末の持ち主は agents 行にしか書いていないので、そこから引く。
	//
	// 1 バッチ = 1 端末なので引くのはバッチごとに 1 回で足りるが、バッチは
	// 500 ms 間隔で来る。TTL 付きで持つ。
	tenants sync.Map // agentID → tenantCacheEntry

	// persistEvents は試験の差し込み口。nil なら pool へ書く（persistToDB）。
	// DB を持たない試験から保存の失敗を差し込むために分けてある。
	persistEvents func(ctx context.Context, agentID string, prepped []preppedEvent) error

	// tenantLookup は試験の差し込み口。nil なら agents 表を引く
	// （lookupAgentTenant）。テナントを持たない行は (nil, nil)、行が無ければ
	// pgx.ErrNoRows を返す形にそろえる。
	tenantLookup func(ctx context.Context, agentID string) (*string, error)

	// insertForTenant は試験の差し込み口。nil なら pool へ書く（insertEvents）。
	// persistEvents と違い、テナントを引く手前（persistToDB）を通す。
	insertForTenant func(ctx context.Context, agentID, tenantID string, prepped []preppedEvent) error

	// rings は agentID → *batchIDRing。送り直された通の照合に使う直近の ID
	// （batch_dedup.go）。その agent のストリームが 1 本も無くなったら外す
	// （acquireBatchRing／releaseBatchRing）。
	ringsMu sync.Mutex
	rings   map[string]*batchIDRing

	// batchIDSink は試験の差し込み口。nil でなければ、ストリームの末尾の ID を
	// DB の代わりにここへ渡す（rememberStreamBatches）。
	batchIDSink func(agentID string, ids []int64)

	// batchIDFlushEvery は試験の差し込み口。0 なら midStreamBatchIDFlush。
	batchIDFlushEvery time.Duration
}

// tenantCacheEntry は resolveTenant の 1 件。空の tenant は「agents 行が
// 無い」か「テナントを持たない行だった」で、列の DEFAULT（既定テナント）に
// 落とす。**引けなかった（DB に聞けなかった）ことはキャッシュしない**（B16）
// —— 以前は引けなかったことも空としてキャッシュしたので、DB の一時的な
// 失敗 1 回で、その端末のイベントが 5 分間すべて既定テナントへ入った。
type tenantCacheEntry struct {
	tenant string
	at     time.Time
}

// tenantCacheTTL は端末のテナントを引き直す間隔。端末が別テナントへ移るのは
// 稀だが、移ったあと永久に古いテナントへ書き続けるのは避ける。
const tenantCacheTTL = 5 * time.Minute

// SetUninstallGuardProvider wires the uninstall-password material into the gRPC
// heartbeat reply. A func rather than a store handle so this package keeps no
// dependency on uninstall protection and stays constructible without it.
func (s *Server) SetUninstallGuardProvider(f func(ctx context.Context, agentID string) map[string]any) {
	s.uninstallGuard = f
}

// SetIsolationAllowIPs sets the addresses that stay reachable while isolated.
// Entries are single IPv4 addresses or CIDR blocks; see ParseAllowIPs.
func (s *Server) SetIsolationAllowIPs(ips []string) { s.isolationAllowIPs = ips }

// gracefulStopTimeout bounds how long a shutdown waits for in-flight RPCs to drain
// before forcing a stop, so a stuck stream can't block the whole shutdown past the
// orchestrator's termination grace period.
const gracefulStopTimeout = 15 * time.Second

// AgentStore handles agent database operations.
type AgentStore interface {
	UpsertAgent(ctx context.Context, agent *AgentRecord) error
	UpdateLastSeen(ctx context.Context, agentID, hostname string, ips []string, agentVersion, osVersion, osType string) error
	UpdateProtectionMode(ctx context.Context, agentID, mode string) error
	UpdateTelemetryMode(ctx context.Context, agentID, mode, detail string) error
	UpdateMetrics(ctx context.Context, agentID string, cpuUsage, memoryUsageMB, totalMemoryMB *float64) error
	UpdateSelfMemory(ctx context.Context, agentID string, m *store.AgentSelfMemory) error
	// UpdateRuleBundleVersion records the rule-bundle version the endpoint has
	// applied (台帳 P4-21). An empty version writes nothing.
	UpdateRuleBundleVersion(ctx context.Context, agentID, version string) error
	ResolveAgentOfflineAlerts(ctx context.Context, agentID string) error
	GetAgentByID(ctx context.Context, id string) (*AgentRecord, error)
	// proof は更新（renew:）のときに端末が送る所持証明（store.RenewalProof）。
	// 確かめるのは署名口なので、ここでは中身を見ずにそのまま渡す。
	SignCSR(ctx context.Context, enrollToken, proposedAgentID, csr string, proof store.RenewalProof) (signedCert, caCert, agentID string, err error)
	UpdateCertExpiry(ctx context.Context, agentID string, notAfter time.Time) error
	VerifyEnrollmentToken(ctx context.Context, token, pubKeySHA256 string) error
	ClaimAgentCert(ctx context.Context, agentID, pubKeySHA256, hostname, osType string) (bool, error)
	RecordCertKey(ctx context.Context, agentID, pubKeySHA256 string) error
	AgentCertPins(ctx context.Context, agentID string) (AgentCertPin, bool, error)
	PinAgentCertKey(ctx context.Context, agentID, pubKeySHA256 string) (bool, error)
	ClearPrevCertKey(ctx context.Context, agentID string) error
	// ReleaseAgentCertClaim undoes this request's ClaimAgentCert when the
	// signer then refused the enrollment token (see store.ReleaseAgentCertClaim).
	ReleaseAgentCertClaim(ctx context.Context, agentID, pubKeySHA256 string, rowWasNew bool) error
	// IssueAgentRESTTokenIfAbsent issues the per-agent REST secret
	// (X-Agent-Token) to an agent that holds none and returns it; "" when the
	// agent already holds one. Only its SHA-256 is stored.
	IssueAgentRESTTokenIfAbsent(ctx context.Context, agentID string) (string, error)
	// RotateAgentRESTToken issues a new REST secret, replacing any the agent
	// held, and returns it.
	RotateAgentRESTToken(ctx context.Context, agentID string) (string, error)
}

// AgentCertPin is what the connection-time certificate check needs to know
// about an agent: which public keys may be presented, and — for rows that
// predate the fingerprint column — the expiry the server recorded at issuance.
//
// この package は internal/store を import しない（cmd/ingestion の adapter が
// 型を変換する）ので、store.AgentCertPin とは別に持つ。
type AgentCertPin struct {
	Current  string
	Previous string
	NotAfter *time.Time
}

// AgentRecord mirrors the agents table.
type AgentRecord struct {
	ID            string
	Hostname      string
	OSType        string
	OSVersion     string
	AgentVersion  string
	IPAddresses   []string
	Status        string
	LastSeen      time.Time
	ConfigVersion int
	TLSThumbprint string
	// MachineID は端末の指紋（OS の machine id の SHA-256）。指紋を送らない
	// 旧版の端末では空で、**それは異常ではない**（台帳 P4-36）。
	MachineID string
}

// Command は端末へ送る 1 件のコマンド。置き場は CommandQueue（command_queue.go）。
type Command struct {
	ID       string
	Type     string
	Payload  json.RawMessage
	IssuedAt time.Time
	// Attempts は送り箱から借りた回数（Claim のたびに増える）。2 以上で
	// 送れたら、前の送信が失敗したか、借りた台が落ちた後の送り直し。
	Attempts int
	// leaseToken は送り箱で借りたときの印（DBCommandQueue だけが使う）。
	leaseToken string
}

func NewServer(store AgentStore, pool *pgxpool.Pool, nc *nats.Conn, commander CommandQueue, creds credentials.TransportCredentials) *Server {
	// Upgrade NATS connection to JetStream for persistent, at-least-once delivery.
	// If JetStream is unavailable, we fall back to plain NATS publish.
	js, err := nc.JetStream()
	if err != nil {
		slog.Warn("JetStreamの初期化に失敗しました。通常のNATS publishにフォールバックします", "error", err)
	}

	s := &Server{
		store:      store,
		pool:       pool,
		nats:       nc,
		js:         js,
		commander:  commander,
		tlsCreds:   creds,
		shutdown:   make(chan struct{}),
		enrollGate: newEnrollGate(enrollMaxConcurrent, enrollMaxRefusals, enrollRefusalWindow),
	}

	// Note: NATS command subscriptions are handled by the ingestion server's
	// main.go via type-specific subjects (commands.*.isolate, etc.) to avoid
	// duplicate delivery from a generic commands.> subscription.

	return s
}

// systemAccessUnaryInterceptor / systemAccessStreamInterceptor stamp every
// handler context with the all-tenant claim.
//
// **`main.go` の `store.WithSystemAccess(ctx)` はここには届きません。** あれが
// 効くのは起動時の `store.Connect` までで、gRPC のハンドラが受け取る ctx は
// grpc-go が要求ごとに作る素の ctx です。テナントも名乗りも持たないので、
// `PrepareConn` は `app.tenant_id` を張らず、agents / alerts の RLS
// (migration 451 / 453) は書き込みを SQLSTATE 42501 で拒みます。
//
// **止まり方が「静かに」です。** ハートビートは 30 秒ごとに WARN を 1 行
// 出して続くだけなので、端末は接続できているのに `last_seen` が更新されず、
// 画面では全台が offline に落ちていきます。検証環境で 5 日間、18,259 回
// 拒まれ続けているのを Postgres のログを読むまで誰も気づけませんでした。
//
// 取り込みは全テナントの端末からイベントを受けるので、名乗るのが正しい姿です
// （テナントを引ける経路は、そのあと ctx を上書きして狭められます —— 狭める
// 向きは常に安全で、`prepareConnForTenant` もテナントを優先します）。
func systemAccessUnaryInterceptor(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	return handler(store.WithSystemAccess(ctx), req)
}

func systemAccessStreamInterceptor(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	return handler(srv, &systemAccessStream{ServerStream: ss, ctx: store.WithSystemAccess(ss.Context())})
}

// systemAccessStream overrides Context() so the stream handler sees the stamped
// ctx. grpc.ServerStream has no setter, so wrapping is the only way.
type systemAccessStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *systemAccessStream) Context() context.Context { return s.ctx }

// ListenAndServe starts the gRPC server and registers the IngestionService. On
// ctx cancellation (SIGTERM) it drains gracefully: new RPCs are refused, in-flight
// unary RPCs finish, and long-lived EventStream handlers return promptly (they
// watch s.shutdown), so a rolling deploy no longer SIGKILLs the process mid-stream
// and drops received-but-unpersisted events. A forced Stop bounds the wait.
func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	lis, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", addr, err)
	}

	opts := []grpc.ServerOption{
		grpc.Creds(s.tlsCreds),
		grpc.KeepaliveParams(keepalive.ServerParameters{
			MaxConnectionIdle: 5 * time.Minute,
			Time:              30 * time.Second,
			Timeout:           10 * time.Second,
		}),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime:             15 * time.Second,
			PermitWithoutStream: true,
		}),
		grpc.MaxRecvMsgSize(8 * 1024 * 1024),
		grpc.UnaryInterceptor(systemAccessUnaryInterceptor),
		grpc.StreamInterceptor(systemAccessStreamInterceptor),
		// grpc-go は UnaryInterceptor を先頭に置き、Chain* をその後ろに繋ぐ。
		// クライアント証明書の検査（client_auth.go）は名乗りの後で走る。
		grpc.ChainUnaryInterceptor(s.clientCertUnaryInterceptor),
		grpc.ChainStreamInterceptor(s.clientCertStreamInterceptor),
	}

	srv := grpc.NewServer(opts...)
	v1.RegisterIngestionServiceServer(srv, s)

	go func() {
		<-ctx.Done()
		slog.Info("gRPC ingestion server をグレースフルに停止します")
		close(s.shutdown) // signal EventStream handlers to return
		stopped := make(chan struct{})
		go func() {
			srv.GracefulStop()
			close(stopped)
		}()
		select {
		case <-stopped:
		case <-time.After(gracefulStopTimeout):
			slog.Warn("グレースフル停止がタイムアウトしました。強制停止します", "timeout", gracefulStopTimeout)
			srv.Stop()
		}
	}()

	slog.Info("gRPC ingestion server 起動", "addr", addr)
	if err := srv.Serve(lis); err != nil && err != grpc.ErrServerStopped {
		return err
	}
	return nil
}

// ─── gRPC method implementations ──────────────────────────────

// EventStream is the main bidirectional streaming RPC.
// Agents send event batches up; the server sends commands down.
// errNonUUIDAgentID is returned to an agent whose identifier cannot be stored.
//
// agents.id and events.agent_id are uuid columns, so a non-UUID identifier
// fails at INSERT with SQLSTATE 22P02 — but only after the batch has been
// published to NATS. Detection then evaluates the events and raises alerts for
// an endpoint whose telemetry is discarded and which never appears in the
// console, because its registration failed the same way.
//
// A verification host ran like that for four days: 636,051 error lines, every
// event dropped, "Suspicious Read of /etc/shadow" firing every minute and
// failing to save every minute, and nothing in the endpoint list to explain
// any of it. The console showed a fleet that did not include it.
//
// Rejecting at the edge cannot break a working deployment: an identifier that
// is not a UUID has never been storable, so anything sending one is already
// wholly non-functional. It only changes silent loss into an error the agent
// can log and an operator can act on.
func validAgentID(id string) bool {
	_, err := uuid.Parse(id)
	return err == nil
}

// rejectNonUUIDAgentID builds the gRPC error, naming the offending value so the
// fix (edit the agent's config id) is obvious from a single line.
//
// It deliberately does not emit a metric or a log of its own. This is a
// per-request client error, not a component failure: metrics.BackgroundFailed
// answers "did this background worker break", and the honest answer here is no
// — the server is working exactly as intended and the caller is being told so.
//
// Nor does it log. Heartbeat and GetConfig arrive on an interval, so a line per
// rejection reproduces the very flood this change exists to stop: the incident
// that prompted it was 636,051 log lines from one misconfigured agent. The
// rejection is returned to the caller, which is where it can be acted on.
// EventStream logs once per connection attempt (see below) because that is
// bounded by reconnects rather than by a timer.
func rejectNonUUIDAgentID(agentID string) error {
	return status.Errorf(codes.InvalidArgument,
		"agent ID %q is not a UUID; events and registration for it cannot be stored "+
			"(agents.id and events.agent_id are uuid columns). Set a UUID as the agent's id.",
		agentID)
}

func (s *Server) EventStream(stream v1.IngestionService_EventStreamServer) error {
	agentID := extractAgentIDFromCert(stream.Context())
	if agentID == "" {
		return status.Error(codes.Unauthenticated, "agent ID not found in certificate CN")
	}
	if !validAgentID(agentID) {
		// Once per connection attempt, not per event: enough for an operator to
		// find the offending host, without the per-interval flood.
		slog.Warn("エージェントIDがUUIDではないため接続を拒否しました",
			"agent_id", agentID,
			"hint", "エージェントの config の id を UUID にしてください")
		return rejectNonUUIDAgentID(agentID)
	}

	// Populate hostname cache from DB if not already known
	if _, ok := s.hostnames.Load(agentID); !ok {
		if rec, err := s.store.GetAgentByID(stream.Context(), agentID); err == nil {
			s.hostnames.Store(agentID, rec.Hostname)
		}
	}

	slog.Info("エージェントが接続しました", "agent", agentID)

	// 受領通知（B13）。agent は stream.Send の成功では通を手放さず、ここで
	// 返す累計数が届くまで持っている（切れたら退避へ戻して送り直す）。
	// 求めた agent にだけ、ヘッダをすぐ出して「返す」と知らせる。古い agent
	// には何も変えない。
	wantAck := wantsBatchAck(stream.Context())
	if wantAck {
		if err := stream.SendHeader(metadata.Pairs(batchAckMDKey, "1")); err != nil {
			return err
		}
	}
	// received は処理し終えた通の累計数。ackReady は本体のループに「返す数が
	// 増えた」と知らせる（容量 1 で、溜まった分は 1 回の送信にまとまる）。
	// 送信は本体のループだけが行う —— ServerStream.Send は並行に呼べない。
	var received atomic.Uint64
	ackReady := make(chan struct{}, 1)

	// done is closed when the receive goroutine exits
	done := make(chan error, 1)

	// このストリームで処理した通の末尾。終わりに DB へ書く（batch_dedup.go）。
	// 受領数が届かずに送り直され得るのは末尾だけ。停止のときは handler が
	// 処理中の通を待ってから書く（streamTail）。
	tail := newStreamTail()
	tailCtx := context.WithoutCancel(stream.Context())
	ring := s.acquireBatchRing(agentID)

	// Goroutine: receive event batches from the agent
	safego.Go("ingestion.Server.EventStream", func() {
		// **panic しても done に知らせてから上げる。** 知らせないと本体の
		// ループは生き残り、keepalive を送り続ける —— 端末からは健全な接続に
		// 見えたまま、イベントを 1 件も受け取らない状態になる（再接続も起きない）。
		// done は容量 1 で、送るのはこの goroutine の 1 回だけなので詰まらない。
		defer func() {
			if r := recover(); r != nil {
				done <- fmt.Errorf("受信ワーカーが panic しました: %v", r)
				panic(r) // safego が数えてスタックを残す
			}
		}()
		defer func() {
			tail.lock()
			s.flushTail(tailCtx, agentID, tail)
			tail.unlock()
			// 末尾を DB に書いてから外す。外した後の送り直しは DB で照合する。
			s.releaseBatchRing(agentID, ring)
		}()
		// handle は 1 通を処理する。錠を持ったまま走り、panic しても外す。
		// 戻り値が nil でなければストリームを閉じる（done に渡す）。stop は
		// 停止で末尾を書き終えた後に届いた通で、処理せずに抜ける。
		handle := func(batch *v1.EventBatch) (closeErr error, stop bool) {
			tail.lock()
			defer tail.unlock()
			if tail.stopped {
				return nil, true
			}
			// Persist with a context detached from the stream so a batch that has
			// already been received is fully written even if the stream is torn
			// down (client disconnect or server shutdown) mid-persist.
			// 送り直された通（受領数が届く前に切れた）が既に保存済みなら、
			// 保存せずに数えるだけにする（B13 (1)。batch_dedup.go）。
			persistCtx := context.WithoutCancel(stream.Context())
			batchID, hasID, resent := splitBatchID(batch.GetSequenceId())
			if hasID {
				ring.proc.Lock()
				defer ring.proc.Unlock()
			}
			if hasID && resent && s.resentBatchAlreadyStored(persistCtx, ring, agentID, batchID) {
				slog.Info("送り直された通は保存済みなので数えるだけにします",
					"agent", agentID, "events", len(batch.GetEvents()))
				metrics.IngestionDuplicateBatches.Inc()
			} else if err := s.publishEventBatch(persistCtx, agentID, batch, wantAck); err != nil {
				// 保存できなかった通は数えない。累計数なので途中の 1 通だけを
				// 抜かして先を数えることはできない —— ストリームを閉じ、agent に
				// 受領待ち（この通とその後に送った分）を退避へ戻させる。
				// 送り直しの間隔は agent の再接続の待ち（短命の接続は指数的に
				// 伸びる。最大 5 分）が決めるので、DB が止まっている間に嵐に
				// ならない。古い agent（ack を求めない）には閉じない —— 閉じても
				// 送り直さないので、後続の分まで失うだけになる。
				slog.Warn("イベントを保存できなかったのでストリームを閉じます（端末が送り直します）",
					"agent", agentID, "error", err)
				return status.Errorf(codes.Unavailable, "イベントを保存できませんでした。送り直してください: %v", err), false
			}
			if hasID {
				ring.add(batchID)
				tail.ids.add(batchID)
				tail.fresh = append(tail.fresh, batchID)
			}
			// 処理し終えてから数える。publishEventBatch が panic したら数えない
			// ので、その通は agent が送り直す。
			if wantAck {
				received.Add(1)
				select {
				case ackReady <- struct{}{}:
				default:
				}
			}
			return nil, false
		}
		for {
			batch, err := stream.Recv()
			if err == io.EOF {
				done <- nil
				return
			}
			if err != nil {
				done <- err
				return
			}
			closeErr, stop := handle(batch)
			if stop {
				done <- nil
				return
			}
			if closeErr != nil {
				done <- closeErr
				return
			}
		}
	})

	// Main loop: poll for commands to push down to the agent
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	// 処理した通の ID を数秒ごとに DB へ書き足す（別の台への再接続のため）。
	// 半開きのストリームには新しい通が来ないので、受信の側では書けない。
	idFlush := time.NewTicker(s.batchIDFlushInterval())
	defer idFlush.Stop()
	// 送り箱を次に必ず見る時刻（ゼロ値 = 最初の tick で見る）。
	var nextCommandPoll time.Time

	for {
		select {
		case err := <-done:
			if err != nil {
				slog.Warn("イベントストリームが切断されました", "agent", agentID, "error", err)
			} else {
				slog.Info("エージェントが切断しました", "agent", agentID)
			}
			return err

		case <-stream.Context().Done():
			slog.Info("ストリームコンテキストがキャンセルされました", "agent", agentID)
			return nil

		case <-s.shutdown:
			// Server is shutting down (SIGTERM). Return so GracefulStop can drain.
			// **処理中の通を待ってから末尾の ID を書く**（batch_dedup.go の
			// streamTail）。GracefulStop は handler しか待たないので、受信の
			// goroutine に任せると書く前にプロセスが終わり得る。
			slog.Info("サーバー停止中、エージェントストリームを閉じます", "agent", agentID)
			if tail.tryLock(shutdownTailWait) {
				tail.stopped = true
				s.flushTail(tailCtx, agentID, tail)
				tail.unlock()
			} else {
				slog.Warn("停止までに処理中の通が終わらず、末尾の ID を書けませんでした（再接続先で二重に入り得ます）",
					"agent", agentID)
			}
			return nil

		case <-idFlush.C:
			s.flushFreshBatchIDs(tailCtx, agentID, tail)

		case <-ackReady:
			// command を持たない keepalive の形で運ぶ。agent は何も実行しない。
			if err := stream.Send(&v1.ServerCommand{CommandId: keepalivePingID, BatchesReceived: received.Load()}); err != nil {
				slog.Warn("受領通知の送信に失敗しました — ストリーム切断", "agent", agentID, "error", err)
				return err
			}

		case <-ticker.C:
			// 送り箱を見るのは、この台で積まれた印があるときか、前に見てから
			// CommandPollFallback が過ぎたとき（別の台が積んだ分・借りたまま
			// 落ちた台の分）。最初の tick では必ず見る —— 再起動・再接続の前に
			// 積まれていた分をここで送る。
			if now := time.Now(); s.commander.Due(agentID) || !now.Before(nextCommandPoll) {
				nextCommandPoll = now.Add(CommandPollFallback)
				if err := s.deliverCommands(stream.Context(), stream.Send, agentID); err != nil {
					return err
				}
			}

			// Keepalive ping every tick, even when there are no commands. This gives
			// the agent's receive watchdog (see agent grpc_client.go runRecvWatchdog)
			// a positive liveness signal so it can distinguish a half-open downstream
			// from a merely idle one, and lets the server probe the downstream every
			// 5s — without it, a half-open stream stays invisible here until the next
			// (rare) real command. A keepalive carries no command oneof, so the agent
			// treats it as liveness-only and executes nothing.
			// 受領を求めた agent には累計数も載せる（取りこぼした通知の埋め合わせ）。
			keepalive := &v1.ServerCommand{CommandId: keepalivePingID}
			if wantAck {
				keepalive.BatchesReceived = received.Load()
			}
			if err := stream.Send(keepalive); err != nil {
				slog.Warn("キープアライブ送信に失敗しました — ストリーム切断", "agent", agentID, "error", err)
				return err
			}
		}
	}
}

// deliverCommands は送り箱から agentID 宛てのコマンドを借りて、積まれた順に送る。
//
// **Send が失敗したら、その 1 件と後ろの全部を送り箱へ戻す**（Release）。
// 以前はメモリのキューを Dequeue で空にしてから送っていたので、失敗した 1 件と
// その後ろが黙って消えた（見直し B11）。返す error はストリームを閉じる理由。
//
// Send が成功した 1 件は Sent で記録し、以後は送らない（command_queue.go の冒頭）。
func (s *Server) deliverCommands(ctx context.Context, send func(*v1.ServerCommand) error, agentID string) error {
	cmds, err := s.commander.Claim(ctx, agentID)
	if err != nil {
		// 送り箱が読めないだけで、ストリームは生きている。ストリームは閉じず、
		// 数えて残し、次の tick で読み直す（cmds は空なので下のループは回らない）。
		// 積まれた行は送り箱に残っているので、読めない間に消えるものは無い。
		NoteCommandQueue(cmdQueueClaimFailed)
		slog.Warn("コマンドの送り箱を読めませんでした（次の tick で読み直します）", "agent", agentID, "error", err)
	}
	for i, cmd := range cmds {
		protoCmd := commandToProto(cmd, s.isolationAllowIPs)
		if protoCmd == nil {
			s.commander.Discard(ctx, agentID, cmd, "端末へ送る形に変換できません")
			continue
		}
		// 送る直前に借りを確かめて延ばす。切れていれば、ここから後ろは別の
		// 者が借り直し得るので送らない（二重に送らない。Codex の指摘）。
		held, herr := s.commander.Hold(ctx, agentID, cmd)
		if herr != nil || !held {
			NoteCommandQueue(cmdQueueLeaseLost)
			slog.Warn("送る直前に送り箱の借りを確かめられませんでした（ここから後ろは送らず、借りの期限の後に送ります）",
				"agent", agentID, "command_id", cmd.ID, "held", held, "error", herr)
			break
		}
		// フォレンジックのジョブは、送る前に running にする。もう pending で
		// ないもの（期限切れで失敗にした・取り消した）は送らない —— 端末が
		// 重い取得をしても、結果は捨てられるだけ。
		// ★借りを確かめた**後に**する。先に running にすると、借りが切れて送らな
		// かったジョブは pending でなくなり、二度と送られない（Codex の指摘）。
		if isForensicsJobID(cmd.ID) && !s.claimForensicsJob(ctx, agentID, cmd.ID) {
			s.commander.Discard(ctx, agentID, cmd, "待っていないフォレンジックのジョブ")
			continue
		}
		if err := send(protoCmd); err != nil {
			slog.Warn("コマンド送信に失敗しました（送り箱へ戻し、次の接続で送ります）",
				"agent", agentID, "command_id", cmd.ID, "type", cmd.Type, "戻した件数", len(cmds)-i, "error", err)
			// running にしたジョブは pending に戻す。戻さないと、次の接続で
			// 「待っていないジョブ」として捨てられ、二度と送られない（Codex の指摘）。
			if isForensicsJobID(cmd.ID) {
				s.unclaimForensicsJob(ctx, agentID, cmd.ID)
			}
			s.commander.Release(ctx, agentID, cmds[i:])
			return err
		}
		_ = s.commander.Sent(ctx, agentID, cmd) // 失敗は Sent が数えて残す
		slog.Info("コマンドを送信しました", "agent", agentID, "type", cmd.Type, "command_id", cmd.ID, "attempts", cmd.Attempts)
	}
	return nil
}

// Enroll registers a new agent and issues a signed client certificate.
//
// Enroll is the one RPC that needs no client certificate under mTLS, so it
// goes through enrollGate first (enroll_limit.go): a bound on concurrent
// enrollments and on refused tokens per source address.
func (s *Server) Enroll(ctx context.Context, req *v1.EnrollRequest) (*v1.EnrollResponse, error) {
	if s.enrollGate == nil {
		return s.enroll(ctx, req)
	}
	return s.enrollGate.guard(ctx, func(ctx context.Context) (*v1.EnrollResponse, error) {
		return s.enroll(ctx, req)
	})
}

func (s *Server) enroll(ctx context.Context, req *v1.EnrollRequest) (*v1.EnrollResponse, error) {
	slog.Info("新しいエージェントを登録中",
		"hostname", clipForLog(req.GetHostname()),
		"os", clipForLog(req.GetOsType()),
	)

	token := req.GetEnrollmentToken()
	renewal := strings.HasPrefix(token, "renew:")

	requested, err := claimedAgentID(ctx)
	if err != nil {
		return nil, err
	}
	// 更新はいまの証明書の提示を必須にし、その CN を端末の身元とする
	// （client_auth.go の renewalCertCN）。名乗った ID が CN と違えば、
	// 更新トークンを消費する前に断る。
	var renewCN string
	if renewal {
		if renewCN, err = s.renewalCertCN(ctx); err != nil {
			return nil, err
		}
		if renewCN != "" && requested != "" && requested != renewCN {
			return nil, status.Errorf(codes.PermissionDenied,
				"agent_id %q does not match the client certificate (CN %q)", requested, renewCN)
		}
	}
	// **エージェント行に触る前にトークンを確かめる。** 下の ClaimAgentCert は
	// ID を押さえる書き込みなので、トークンを持たない者に走らせると、未登録の
	// 端末の ID を先に押さえて新しい ID に追いやれてしまう。
	// 更新（renew:）は SignCSR が ID と更新トークンの組を照合する。
	if !renewal {
		// 発行したトークン（edr_et_）は、使い切っていても同じ鍵の再試行（応答が
		// 届かなかった端末）は通すので、照合に CSR の鍵の指紋が要る。
		// **共通トークンでは CSR を読む前に照合する。** 9091 は証明書なしで届く口
		// なので、トークンを持たない相手に公開鍵の検証をさせない。
		var verifyKey string
		if strings.HasPrefix(token, store.EnrollmentTokenPrefix) {
			if verifyKey, err = csrPublicKeySHA256(req.GetCsr()); err != nil {
				return nil, status.Errorf(codes.InvalidArgument, "CSR を読めません: %v", err)
			}
		}
		// PermissionDenied は「このトークンは通らない」の意味に限る。エージェントは
		// これを見てトークンを退避し、再試行をやめる。DB に届かないといった一時的な
		// 失敗まで PermissionDenied にすると、有効なトークンを捨てさせてしまう。
		if err := s.store.VerifyEnrollmentToken(ctx, token, verifyKey); err != nil {
			if errors.Is(err, store.ErrInvalidEnrollmentToken) {
				logRefusedEnrollment(ctx, req, token, requested, err)
				return nil, status.Errorf(codes.PermissionDenied, "登録トークンの検証に失敗しました: %v", err)
			}
			return nil, status.Errorf(codes.Unavailable, "登録トークンを確かめられません: %v", err)
		}
	}
	keyHash, err := csrPublicKeySHA256(req.GetCsr())
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "CSR を読めません: %v", err)
	}

	// 名乗った ID に印（証明書の発行記録）がまだ無いかを、押さえる前に見ておく。
	// 署名口がトークンで断ったとき、この要求が付けた印だけを外すため。
	var claimNew, rowWasNew bool
	if !renewal && requested != "" {
		pin, found, perr := s.store.AgentCertPins(ctx, requested)
		if perr == nil {
			claimNew = !found || pin.Current == ""
			rowWasNew = !found
		}
	}

	// Free の台数の上限（license/free_seats.go）。**トークンを確かめた後、
	// 何も書く前に**見る —— 断った登録はトークンも ID も消費しない。
	//
	// 席を持つ端末として除くのは、**名乗った ID を同じ鍵で取り直す**ときだけ。
	// 名乗るだけで除くと、トークンを持つ者が既存の端末の ID を名乗って除かれ、
	// 鍵が違うので ClaimAgentCert が新しい ID を振って 1 台増える（#2516 の
	// レビュー指摘。設定を写して ID を使い回した端末も同じ形になる）。
	//
	// Free のときはロックを持ったまま行を書き終えるまで進む（release を defer）。
	// 同時に来た登録が、どちらも空きありと数えて両方入るのを防ぐ。
	//
	// ResourceExhausted にするのは、PermissionDenied だと端末がトークンを
	// 退避して再試行をやめるから。席が空けば（端末を外せば）同じトークンの
	// まま次の再試行で入れる。
	//
	// **数えられなかったときは通す**（fail-open）。DB が読めないなら登録も
	// どのみち進まないし、上限の確認のせいで保護が止まるのは順序が逆。
	if !renewal && s.pool != nil {
		// 席を持つ端末かは、**席のロックを取った後に**読み直す（AdmitFreeAgent が
		// ロックの中で呼ぶ）。外で読むと、鍵の無い行を 2 つの鍵が同時に名乗った
		// とき、どちらも「取り直し」として除かれ、後の方は ClaimAgentCert に
		// 負けて新しい ID が振られる —— 1 台増える（#2516 のレビュー指摘）。
		seatOf := func(ctx context.Context) string {
			if requested != "" {
				// ClaimAgentCert がこの ID を取れる条件と同じ（証明書をまだ
				// 発行していないか、同じ鍵）。取れないなら新しい ID が振られて
				// 1 台増える。
				// 鍵の記録だけでなく発行の印（cert_issued_at）も見る。印があって
				// 鍵の記録が無い古い行は、ClaimAgentCert が誰にも取らせない。
				ok, cerr := store.AgentIDClaimableByKey(ctx, s.pool, requested, keyHash)
				if cerr != nil {
					slog.Warn("名乗った ID を取り直せるか読めないまま台数を数えます", "error", cerr)
				}
				if ok {
					return requested
				}
			}
			// 同じトークンを同じ鍵で使い直している（応答が届かなかった再試行）。
			// SignCSR は 1 回目の端末の ID で出すので、席は増えない（#2516）。
			prev, perr := store.EnrollmentTokenAgentFor(ctx, s.pool, token, keyHash)
			if perr != nil {
				slog.Warn("登録トークンの使用記録を読めないまま台数を数えます", "error", perr)
			}
			return prev
		}
		release, serr := license.AdmitFreeAgent(ctx, s.pool, seatOf)
		defer release()
		if serr != nil {
			if license.IsSeatLimit(serr) {
				slog.Warn("Free プランの台数の上限で登録を断りました",
					"hostname", clipForLog(req.GetHostname()), "agent_id", requested, "reason", serr)
				return nil, status.Error(codes.ResourceExhausted, serr.Error())
			}
			slog.Warn("Free プランの台数を確かめられないまま登録を通します",
				"hostname", clipForLog(req.GetHostname()), "error", serr)
		}
	}

	agentID, claimed, err := s.enrollAgentID(ctx, requested, renewal, keyHash, req)
	if err != nil {
		return nil, err
	}

	// Sign the CSR using the server CA.
	// 更新（renew:）では SignCSR が更新トークンから既存の行を引き、その ID を
	// 返す（#1311）。x-agent-id を送らない更新でも、採番し直さずに同じ端末のまま
	// 証明書が出る（mTLS の身元は CN で決まるので、変わると履歴が分断される）。
	proposedID := agentID
	signedCert, caCert, agentID, err := s.store.SignCSR(ctx, token, proposedID, req.GetCsr(), renewalProofOf(req, renewal))
	if err != nil {
		// 登録ではトークンは上で確かめ済みなので、ここでの失敗は CA の読み込みなど
		// サーバ側の問題。更新では SignCSR が更新トークンを照合するので拒否もあり得る。
		// 署名は api の署名口が行う（casigner）。**届かないのは一時的な失敗**なので
		// Unavailable にし、端末にトークンを捨てさせない（更新トークンも消費されない）。
		code := codes.Internal
		switch {
		case errors.Is(err, casigner.ErrUnavailable):
			code = codes.Unavailable
		case renewal || errors.Is(err, store.ErrInvalidEnrollmentToken):
			code = codes.PermissionDenied
		}
		// 事前照合を通った後で署名口がトークンを断った（同じトークンの最後の
		// 1 回を他の端末に取られた等）。押さえた ID の印を残すと、署名されて
		// いない ID が「発行済み」に見える。この要求が付けた印だけを外す。
		if !renewal && claimed && claimNew && errors.Is(err, store.ErrInvalidEnrollmentToken) {
			if rerr := s.store.ReleaseAgentCertClaim(ctx, proposedID, keyHash, rowWasNew); rerr != nil {
				slog.Warn("断られた登録の ID の印を外せませんでした",
					"agent_id", proposedID, "error", rerr)
			}
		}
		return nil, status.Errorf(code, "CSRの署名に失敗しました: %v", err)
	}
	if renewCN != "" && agentID != renewCN {
		// 更新トークンは別の端末のもの。トークンは消費済みだが、署名した証明書は
		// 渡さない。更新スケジューラが次の周期で本来の端末に新しいトークンを出す。
		slog.Warn("証明書の更新を拒否しました（提示された証明書が別の端末のもの）",
			"token_agent", agentID, "cert_cn", renewCN)
		return nil, status.Error(codes.PermissionDenied,
			"renewal token does not belong to the agent identified by the presented certificate")
	}
	if agentID != proposedID && !renewal {
		// 発行した登録トークンを同じ鍵で使い直した（応答が届かなかった端末の
		// 再試行）。署名口は 1 回目の端末の ID で証明書を出す（migration 521）。
		slog.Info("登録トークンの再試行です。1 回目の端末の ID で登録します",
			"agent_id", agentID, "proposed_agent_id", proposedID)
	} else if agentID != proposedID {
		// 更新トークンの持ち主（既存の行）を正とする。名乗った ID と違うのは、
		// x-agent-id を送らない古いエージェントの更新（採番した proposedID は捨てる）。
		if requested != "" {
			slog.Warn("更新トークンの端末と名乗った ID が違います。トークンの端末で更新します",
				"agent_id", agentID, "requested_agent_id", requested)
		} else {
			slog.Info("証明書を更新しました（IDは維持）", "agent_id", agentID, "hostname", req.GetHostname())
		}
	}

	// Save agent to database
	// 端末の指紋を行に載せる。**世代を繋ぐためだけ**で、ID は振り直したままにする
	// （統合しない理由は台帳 P4-36 と migration 565 のコメント）。
	agent := &AgentRecord{
		ID:           agentID,
		MachineID:    req.GetMachineId(),
		Hostname:     req.GetHostname(),
		OSType:       req.GetOsType(),
		OSVersion:    req.GetOsVersion(),
		AgentVersion: req.GetAgentVersion(),
		IPAddresses:  req.GetIpAddresses(),
		Status:       "online",
		LastSeen:     time.Now(),
	}

	if err := s.store.UpsertAgent(ctx, agent); err != nil {
		return nil, status.Errorf(codes.Internal, "エージェントの保存に失敗しました: %v", err)
	}

	switch {
	case renewal:
		// 更新で鍵が変わった。同じ鍵での再登録（ClaimAgentCert）は今の鍵で
		// 照合されるべきなので記録し直す。証明書はもう署名済みで更新トークンも
		// 消費済みのため、ここで失敗を返すと端末は証明書を失う。警告に留める。
		if err := s.store.RecordCertKey(ctx, agentID, keyHash); err != nil {
			slog.Warn("更新後の公開鍵を記録できませんでした", "agent_id", agentID, "error", err)
		}
	case !claimed:
		// サーバが振った新しい ID。署名前に押さえると、署名に失敗したとき
		// 空の行が残るので、行を作った後で押さえる。振ったばかりの UUID を
		// 他が取り合うことは無いが、押さえられなければ証明書は渡さない
		// （渡すと「発行済み」の記録が無い証明書が出回る）。
		ok, err := s.store.ClaimAgentCert(ctx, agentID, keyHash, req.GetHostname(), req.GetOsType())
		if err != nil || !ok {
			return nil, status.Errorf(codes.Internal, "証明書の発行を記録できませんでした (agent_id=%s): %v", agentID, err)
		}
	}

	// Parse the signed cert to extract NotAfter and persist it so the cert
	// renewer scheduler can detect approaching expiry. Whether the ID holds a
	// certificate is recorded by ClaimAgentCert, not by this column, so a
	// failure here must not fail the enrollment — the endpoint already has the
	// certificate.
	//
	// **ただし「記録し損ねただけ」では済まない。** `cert_not_after` が NULL の
	// ままだと、以前の `ListExpiringAgents` はその行を選ばず、**その端末は一度も
	// 更新されずに黙って切れた**。いまは store 側が「発行済みなのに期限が
	// 未記録」の行も更新対象に含めるので、ここで落ちても次の巡回が拾い直す。
	// 失敗は必ず記録に残す（無言で落とすと、拾い直す仕組みが壊れたときに
	// 気づく手がかりが無くなる）。
	if notAfter, parseErr := parseCertNotAfter(signedCert); parseErr == nil {
		if dbErr := s.store.UpdateCertExpiry(ctx, agentID, notAfter); dbErr != nil {
			slog.Warn("cert_not_afterの保存に失敗しました。更新は次の巡回が拾い直します",
				"agent_id", agentID, "error", dbErr)
		}
	} else {
		slog.Warn("署名した証明書の期限を読めませんでした。更新は次の巡回が拾い直します",
			"agent_id", agentID, "error", parseErr)
	}

	// Cache hostname for event enrichment
	s.hostnames.Store(agentID, req.GetHostname())

	// REST 用の秘密値。agent 向けの REST（ハートビート等）は :id とこの値を
	// 結び付けて認証します。
	//
	//   登録（登録トークン）  入れ替えて返す。登録トークンが根拠なので、
	//                         入れ直しや、応答を保存し損ねた後の再試行でも、
	//                         端末は必ず使える値を受け取る。「持っていなければ
	//                         発行」だと、保存し損ねた端末は二度と受け取れない
	//   更新（renew:）        持っていない端末にだけ発行する。入れ替えると、
	//                         端末が保存に失敗した瞬間に以後の REST が全部
	//                         401 になる
	//
	// 発行に失敗しても登録は止めません。証明書は発行済みで、秘密値の無い
	// 端末は移行モードならハートビートで受け取れます。enforce では REST が
	// 401 になるので、ログで分かるようにします。
	issueToken := s.store.RotateAgentRESTToken
	if renewal {
		issueToken = s.store.IssueAgentRESTTokenIfAbsent
	}
	agentToken, tokErr := issueToken(ctx, agentID)
	if tokErr != nil {
		slog.Error("端末の REST 用の秘密値を発行できませんでした（enforce では REST が 401 になります）",
			"agent_id", agentID, "renewal", renewal, "error", tokErr)
	}

	slog.Info("エージェントの登録が完了しました", "agent_id", agentID, "hostname", req.GetHostname())

	return &v1.EnrollResponse{
		AgentId:    agentID,
		SignedCert: signedCert,
		CaCert:     caCert,
		AgentToken: agentToken,
	}, nil
}

// claimedAgentID returns the ID the endpoint names in x-agent-id, in canonical
// form (lower-case, hyphenated). uuid.Parse also accepts upper case, braces,
// no hyphens and urn:uuid:, and the value becomes the certificate CN and the
// key of string-keyed state (the hostname cache, command queues), so it must
// be one spelling. "" means none was sent.
func claimedAgentID(ctx context.Context) (string, error) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return "", nil
	}
	vals := md.Get("x-agent-id")
	if len(vals) == 0 || vals[0] == "" {
		return "", nil
	}
	if !validAgentID(vals[0]) {
		return "", rejectNonUUIDAgentID(vals[0])
	}
	return uuid.MustParse(vals[0]).String(), nil
}

// csrPublicKeySHA256 returns the hex SHA-256 of the CSR's SubjectPublicKeyInfo
// after checking the CSR's self-signature (proof the caller holds the key).
func csrPublicKeySHA256(csrPEM string) (string, error) {
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil {
		return "", fmt.Errorf("PEM ではありません")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return "", err
	}
	if err := csr.CheckSignature(); err != nil {
		return "", err
	}
	return spkiSHA256(csr.RawSubjectPublicKeyInfo), nil
}

// spkiSHA256 hashes a DER SubjectPublicKeyInfo.
//
// **CSR と証明書で同じ関数を使う。** 発行時は CSR の SPKI を、接続時は提示された
// 証明書の SPKI をハッシュして同じ値と比べるので、片方だけ計算の仕方が変わると
// 照合が**常に一致しなくなり**、全端末が締め出される。x509 の
// RawSubjectPublicKeyInfo は CSR と証明書で同じバイト列（同じ鍵なら同じ DER）。
func spkiSHA256(rawSPKI []byte) string {
	sum := sha256.Sum256(rawSPKI)
	return hex.EncodeToString(sum[:])
}

// enrollAgentID decides which agent ID a certificate is issued for, and
// reports whether that ID has already been claimed for this key (so Enroll
// does not claim it again after signing).
//
// **以前は毎回 generateID() でした。** 端末は x-agent-id で自分の ID を
// 名乗れるのに、それを見ずに新しい ID を振っていたため、2 つ壊れていました。
//
//   - インストーラ（install.ps1 / install.sh）は ID を自分で振って agent.toml に
//     書き、ハートビートがその ID で agents 行を作る。後から登録すると別の ID に
//     なり、**同じ端末が 2 行になる**（入れ直しで ID が変わる事故と同じ形）。
//   - 証明書の更新は "renew:<token>" で Enroll を呼ぶが、SignCSR は更新トークンを
//     **新しく振った ID に対して**照合するので、必ず失敗していた。
//
// 名乗られた ID を使うのは次の場合だけです。
//
//   - 更新（"renew:"）: SignCSR がその ID の更新トークンを照合するので、
//     名乗った ID の持ち主であることはそこで確かめられる。
//   - ClaimAgentCert が取れた: その ID に証明書を一度も渡していない（ハートビートが
//     作っただけの行か、行がまだ無い）か、渡した相手と同じ鍵での登録し直し
//     （応答が届かなかった、証明書の保存に失敗した）。確認と記録は 1 文なので、
//     同じ ID への同時登録で証明書が 2 枚出ることはない。
//
// 他の鍵に証明書を渡した ID を登録トークンで取り直すことはできません（それを
// 許すと、トークンを持つ者が登録済み端末の証明書を作れてしまう）。そのときは
// 従来どおり新しい ID を振ります。
//
// 平文 gRPC では x-agent-id だけで誰でもその端末を名乗れるので、未発行の ID を
// トークン所持者が先に押さえても、渡すものは無い。mTLS に移ったらこの前提は
// 崩れる（P1-13 の残り）。
func (s *Server) enrollAgentID(ctx context.Context, requested string, renewal bool, keyHash string, req *v1.EnrollRequest) (string, bool, error) {
	if requested == "" {
		return generateID(), false, nil
	}
	if renewal {
		return requested, true, nil
	}
	ok, err := s.store.ClaimAgentCert(ctx, requested, keyHash, req.GetHostname(), req.GetOsType())
	if err != nil {
		return "", false, status.Errorf(codes.Internal, "エージェント ID の確保に失敗しました: %v", err)
	}
	if !ok {
		slog.Warn("別の鍵に証明書を発行済みの ID を名乗る登録要求です。新しい ID を振ります",
			"requested_agent_id", requested)
		return generateID(), false, nil
	}
	return requested, true, nil
}

// parseCertNotAfter decodes a PEM certificate and returns its NotAfter time.
func parseCertNotAfter(certPEM string) (time.Time, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return time.Time{}, fmt.Errorf("PEMデコード失敗")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, err
	}
	return cert.NotAfter, nil
}

// Heartbeat processes agent health reports.
func (s *Server) Heartbeat(ctx context.Context, req *v1.HeartbeatRequest) (*v1.HeartbeatResponse, error) {
	agentID := req.GetAgentId()
	if !validAgentID(agentID) {
		return nil, rejectNonUUIDAgentID(agentID)
	}

	// Advertise EventStream keepalive support on this unary reply. Heartbeat lands
	// even when the bidi stream is half-open, so this is how the agent learns to arm
	// its receive watchdog from stream-open and detect a downstream that is half-open
	// from birth (see agent runRecvWatchdog). Best-effort: a send-header failure is
	// non-fatal to the heartbeat itself.
	_ = grpc.SetHeader(ctx, metadata.Pairs("x-edr-keepalive", "1"))

	// Prefer hostname from heartbeat; fall back to cache populated by Enroll/EventStream.
	hostname := req.GetHostname()
	if hostname == "" {
		if v, ok := s.hostnames.Load(agentID); ok {
			hostname, _ = v.(string)
		}
	} else {
		// Cache the real hostname for event enrichment
		s.hostnames.Store(agentID, hostname)
	}

	// Read os_version and os_type from proto fields or gRPC metadata headers.
	osVersion := req.GetOsVersion()
	osType := ""
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		if osVersion == "" {
			osVersion = heartbeatMD(md, "x-os-version")
		}
		osType = heartbeatMD(md, "x-os-type")
	}

	// Protection mode (enforce/observe/poll) and effective telemetry mode
	// (ebpf/poll/off) arrive as gRPC metadata to avoid a proto regen (same pattern
	// as x-os-version).
	protectionMode := ""
	telemetryMode := ""
	telemetryDetail := ""
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		protectionMode = heartbeatMD(md, "x-protection-mode")
		telemetryMode = heartbeatMD(md, "x-telemetry-mode")
		telemetryDetail = heartbeatMD(md, "x-telemetry-detail")
	}

	// **隔離状態の突き合わせは、この経路には無いままでした。**
	//
	// HTTP のハートビートは `should_unisolate` を返しますが、`FallbackSender`
	// は gRPC を先に試すので、**gRPC が生きている通常時、その指示は端末に
	// 届きません。** 直る条件（gRPC が落ちている）と直らない条件
	// （gRPC は生きていて指示だけが落ちた）が入れ替わっていました。
	//
	// proto を増やさずに済む形（`x-edr-keepalive` と同じ）で、応答の
	// メタデータに載せます。**DB が唯一の真実**で、指示の送信は速い経路、
	// 届かなければ次のハートビートが直します。
	if agent, aerr := s.store.GetAgentByID(ctx, agentID); aerr == nil {
		reported := "online"
		if req.GetStatus() == v1.HeartbeatRequest_AGENT_STATUS_ISOLATED {
			reported = "isolated"
		}
		headers := isolationHeaders(agent.Status, reported)
		for _, h := range headers {
			_ = grpc.SetHeader(ctx, metadata.Pairs(h, "1"))
		}
		// 端末の報告が DB と一致した → 送出済みの隔離／解除が実機で効いた (#670)。
		// 状態を名乗らない報告（UNSPECIFIED / ERROR）では何もしない。
		st := req.GetStatus()
		if len(headers) == 0 && s.pool != nil &&
			(st == v1.HeartbeatRequest_AGENT_STATUS_ONLINE || st == v1.HeartbeatRequest_AGENT_STATUS_ISOLATED) {
			if ok, cerr := store.ConfirmContainmentObserved(ctx, s.pool, agentID, reported == "isolated"); cerr != nil {
				slog.Warn("隔離／解除の実機反映を記録できませんでした", "agent", agentID, "error", cerr)
			} else if ok {
				slog.Info("隔離／解除が端末で反映されたことを確認しました", "agent", agentID, "reported", reported)
			}
		}
	}

	// UninstallGuard も同じ経路で運ぶ。構造体なので JSON にして 1 ヘッダに
	// 載せる（`x-edr-keepalive` / `x-edr-should-isolate` と同じく proto を
	// 増やさずに済ませる）。送れなかった回は何も載せない —— 端末は手持ちの
	// 設定をそのまま保持するので、古い設定が消えることはない。
	if s.uninstallGuard != nil {
		if guard := s.uninstallGuard(ctx, agentID); guard != nil {
			if b, err := json.Marshal(guard); err != nil {
				slog.Warn("[uninstall] 保護設定を応答に載せられませんでした", "agent", agentID, "error", err)
			} else {
				_ = grpc.SetHeader(ctx, metadata.Pairs("x-edr-uninstall-guard", string(b)))
			}
		}
	}

	if err := s.store.UpdateLastSeen(ctx, agentID, hostname, req.GetIpAddresses(), req.GetAgentVersion(), osVersion, osType); err != nil {
		slog.Warn("ハートビート更新失敗", "agent", agentID, "error", err)
	} else {
		// Agent is back online — resolve any open offline alerts
		if err := s.store.ResolveAgentOfflineAlerts(ctx, agentID); err != nil {
			slog.Warn("オフラインアラートの自動解決に失敗", "agent", agentID, "error", err)
		}
	}

	// Record the reported kernel-protection tier (best-effort; non-fatal).
	if err := s.store.UpdateProtectionMode(ctx, agentID, protectionMode); err != nil {
		slog.Warn("保護モード更新失敗", "agent", agentID, "error", err)
	}

	// Record the effective collection mechanism (best-effort; non-fatal). Kept
	// separate from the protection tier so a capable-but-degraded endpoint —
	// eBPF-capable host silently running /proc polling — is visible in the fleet.
	if err := s.store.UpdateTelemetryMode(ctx, agentID, telemetryMode, telemetryDetail); err != nil {
		slog.Warn("テレメトリモード更新失敗", "agent", agentID, "error", err)
	}

	// Persist reported CPU/memory usage for the fleet health alerter
	// (best-effort; non-fatal).
	// req.CpuUsage は optional です。**送られていなければ測れていない**ので、
	// nil をそのまま渡して列を NULL のままにします。GetCpuUsage() を使うと
	// 未測定が 0（＝アイドル）に化けます。
	if err := s.store.UpdateMetrics(ctx, agentID,
		req.CpuUsage, req.MemoryUsageMb, req.TotalMemoryMb); err != nil {
		slog.Warn("メトリクス更新失敗", "agent", agentID, "error", err)
	}

	// エージェント自身のメモリ上限の状態（P5-45）。超え続けていることは
	// 端末のログにしか無く、RHEL 機は 12 日間誰にも見えなかった。
	// 送らない版（nil）では列を触らない。
	// 読めない報告は書かずに出す（未報告と同じ顔にしない）。
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		if m, perr := selfMemoryFromMD(md); perr != nil {
			slog.Warn("自身のメモリ上限の報告を読めませんでした（今回は書きません）", "agent", agentID, "error", perr)
		} else if err := s.store.UpdateSelfMemory(ctx, agentID, m); err != nil {
			slog.Warn("自身のメモリ上限の状態を更新できませんでした", "agent", agentID, "error", err)
		}
	}

	// 端末が適用したルールバンドルの版（台帳 P4-21）。申告しない古い版の
	// 端末は欄を送らないので、空のときは書かない（前の値を保つ）。形の
	// 合わない値も書かずに出す —— 黙って捨てると、端末とサーバの食い違いが
	// 「古い版の端末」と同じ顔になる。
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		if v := heartbeatMD(md, mdRuleBundleVersion); v != "" {
			if err := s.store.UpdateRuleBundleVersion(ctx, agentID, v); err != nil {
				slog.Warn("適用済みのルールバンドルの版を記録できませんでした", "agent", agentID, "error", err)
			}
		}
	}

	// 端末で起きたテレメトリの欠落（累計）と退避中の件数（2026-12-11）。
	// 以前はどちらもサーバが読んでおらず、端末の中でさえ数えていない経路があった。
	s.lossesOnce.Do(func() {
		// 前回の累計を DB に置けるなら置く（ingestion が複数台でも基準を 1 つにする）。
		var base LossBaseline
		if b, ok := s.store.(LossBaseline); ok {
			base = b
		}
		s.losses = newFleetLossTracker(base)
		safego.Go("ingestion.Server.lossExpiry", func() { s.losses.runExpiry(time.Minute) })
	})
	var dropped map[string]uint64
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		var derr error
		if dropped, derr = eventsDroppedFromMD(md); derr != nil {
			slog.Warn("端末の欠落の報告に読めない項目がありました（読めた分だけ数えます）",
				"agent", agentID, "error", derr)
		}
	}
	if delta := s.losses.observe(ctx, agentID, dropped, req.GetEventsBuffered()); len(delta) > 0 {
		slog.Warn("端末でテレメトリの欠落が増えました",
			"agent", agentID, "hostname", hostname, "増分", delta,
			"events_buffered", req.GetEventsBuffered())
	}

	// Pending commands are delivered exclusively via the EventStream RPC's
	// 5-second ticker (see EventStream above). The agent's heartbeat handler
	// only logs PendingCommandCount and does not execute the command bodies,
	// so dequeuing here would silently drop commands. Leave the queue intact
	// so EventStream picks them up and pushes them to the agent.
	return &v1.HeartbeatResponse{}, nil
}

// GetConfig returns the current agent configuration.
func (s *Server) GetConfig(ctx context.Context, req *v1.ConfigRequest) (*v1.AgentConfig, error) {
	if !validAgentID(req.GetAgentId()) {
		return nil, rejectNonUUIDAgentID(req.GetAgentId())
	}
	// Return default collection config; per-agent policies can be added later
	return &v1.AgentConfig{
		Version: 1,
		Collection: &v1.CollectionConfig{
			EventBatchIntervalMs: 500,
		},
	}, nil
}

// ─── Event publishing ─────────────────────────────────────────

const insertEventSQL = `INSERT INTO events (time, agent_id, event_type, raw_data, event_id)
	VALUES ($1, $2::uuid, $3, $4::jsonb, $5::uuid)`

// insertEventWithTenantSQL は端末のテナントが引けたときの単発 INSERT。
// 列を省いた insertEventSQL は DEFAULT に落ちる（= 既定テナント）ので、
// **引けたなら必ずこちらを使う**。
const insertEventWithTenantSQL = `INSERT INTO events (time, agent_id, event_type, raw_data, event_id, tenant_id)
	VALUES ($1, $2::uuid, $3, $4::jsonb, $5::uuid, $6::uuid)`

// eventInsertChunk bounds how many events go into one multi-row INSERT. A batch is
// normally tens–hundreds of events; the cap keeps the statement well under the
// PostgreSQL 65535-parameter limit (4 params/row) even for pathologically large
// batches.
const eventInsertChunk = 500

// preppedEvent is one event resolved for persistence + publishing. promoteEventType
// and normalizeEventData are computed once here rather than twice (DB + NATS).
type preppedEvent struct {
	evtType string
	evtTime time.Time
	raw     []byte
	evt     *v1.Event
	idx     int
	// eventID is the row's events.event_id, minted here rather than left to the
	// column DEFAULT so the SAME id can travel on the NATS envelope. Without it
	// the stored row and the published event have no shared identifier, and an
	// alert can never be traced back to the evidence that produced it — see
	// docs/死蔵経路の全数棚卸し_20260810.md §8.
	eventID string
}

// publishEventBatch persists all events in a batch to the DB and publishes them to
// NATS JetStream. DB writes use a single multi-row INSERT per chunk instead of one
// round-trip per event: a burst of ETW/eBPF events would otherwise serialize into N
// sequential INSERT round-trips, throttling ingestion and stressing the pool.
// publishEventBatch は 1 通を処理する。**events への保存が DB の一時的な理由で
// 失敗したら、NATS へは流さずにエラーを返す**（B13）。受領通知を求めた agent の
// ストリームでは、呼び手がこれを見て数えるのをやめ、ストリームを閉じる ——
// agent はその通を退避へ戻して送り直すので、DB が止まっていた間の分が戻る。
// 形が悪いなど送り直しても同じ失敗になる分は、従来どおり数えて捨てる
// （isTransientInsertError）。
//
// canResend は、送り手がこの通を送り直すか（受領通知を求めた agent か）。
// 送り直さない古い agent では、一時的な失敗でもエラーを返さず、書けなかった
// 件数を `edr_ingestion_event_insert_failures_total` に数えて NATS へは流す
// （以前と同じ。Codex の指摘、#2548 —— 数えないと警報
// EDRIngestionEventWritesFailing が鳴らず、失ったことが外から見えない）。
func (s *Server) publishEventBatch(ctx context.Context, agentID string, batch *v1.EventBatch, canResend bool) error {
	platform := platformString(batch.GetPlatform())

	// Resolve every event once (type + timestamp + payload), dropping unresolvable
	// types. Both the DB write and the NATS publish reuse this.
	events := batch.GetEvents()
	prepped := make([]preppedEvent, 0, len(events))
	for i, evt := range events {
		evtType := promoteEventType(evt)
		if evtType == "" {
			continue
		}
		evtTime := evt.GetTimestamp().AsTime()
		if evtTime.IsZero() {
			evtTime = time.Now()
		}
		prepped = append(prepped, preppedEvent{
			evtType: evtType,
			evtTime: evtTime,
			raw:     normalizeEventData(evt),
			evt:     evt,
			idx:     i,
			eventID: uuid.NewString(),
		})
	}

	// Persist first so DB storage is never skipped by a NATS serialization failure.
	var persistErr error
	if s.persistEvents != nil {
		persistErr = s.persistEvents(ctx, agentID, prepped)
	} else if s.pool != nil || s.insertForTenant != nil {
		persistErr = s.persistToDB(ctx, agentID, prepped)
	}
	if persistErr != nil {
		if canResend {
			return persistErr
		}
		unsaved := len(prepped)
		var u *unsavedEventsError
		if errors.As(persistErr, &u) {
			unsaved = u.unsaved
		}
		metrics.IngestionEventInsertFailures.Add(float64(unsaved))
		slog.Warn("イベントを保存できませんでした（送り直さない版の agent なので、この分は失われます）",
			"agent", agentID, "count", unsaved, "error", persistErr)
	}

	// コマンドの実行結果（ACK）は、イベント送信に相乗りしてくる。イベントが
	// 0 件でも ACK だけの通が来るので、早く返る経路の手前で当てる。
	// ★保存に失敗して送り直させる通（上で返った）では当てない。当てると送り
	// 直しでもう一度当たり、2 回目は確定済みの行として already_final に数えられる
	// （A4 の「結び付かなかった ACK」が増えたように見える）。
	s.applyCommandAcks(ctx, agentID, batch.GetAcks())

	if s.nats == nil {
		return nil
	}
	for _, p := range prepped {
		data, err := s.marshalEventPayload(agentID, platform, p.evtType, p.eventID, p.evt)
		if err != nil {
			metrics.BackgroundFailed("event_publish", err, "イベントペイロードのシリアライズに失敗しました", "agent", agentID, "type", p.evtType)
			continue
		}
		// Topic: events.<agentID>.<type>  (detection engine subscribes to events.>)
		topic := fmt.Sprintf("events.%s.%s", agentID, p.evtType)
		// Msg-ID: deduplicates retransmitted events within the JetStream duplicate window.
		msgID := eventMsgID(agentID, p.evtType, p.evt, p.idx)
		s.publishEvent(topic, data, msgID)
	}
	return nil
}

// eventMsgID derives the JetStream de-duplication key for an event. It must be:
//   - STABLE across retransmission of the same event (agents replay their ring
//     buffer on reconnect), so genuine retries ARE deduped within the window; and
//   - DISTINCT for two different events even at the same wall-clock second.
//
// The previous key ("agentID-evtType-second-idx") violated the second property:
// collectors that emit several events in the same second, each as its OWN
// single-event batch (idx=0), produced identical keys — so JetStream silently
// dropped all but the first, and those events reached storage (events table) but
// never the detection engine. Observed live (2026-07): the FIM SHA-256 poller
// emits multiple file events per scan at the same second (authorized_keys,
// .bashrc, /etc/ld.so.preload, …), and the ETW remote-thread sensor emits two
// events ~1ms apart — in both cases the extras were deduped away, silently killing
// the whole class of FIM-poller-based file_event detections.
//
// Folding the event's own Id (which agents make unique per event — a uuid, or the
// "fim_change:<uuid>:<json>" / "memory:<uuid>:…" encoded forms) into a content
// hash fixes the collision while keeping the key identical for a verbatim
// retransmission of the same *v1.Event.
func eventMsgID(agentID, evtType string, evt *v1.Event, idx int) string {
	if id := evt.GetId(); id != "" {
		sum := sha256.Sum256([]byte(agentID + "\x00" + evtType + "\x00" + id))
		return fmt.Sprintf("%s-%s-%x", agentID, evtType, sum[:8])
	}
	// No event Id — fall back to the legacy key. Multi-event batches assign each
	// event a genuinely distinct idx, so this path has no known collision.
	return fmt.Sprintf("%s-%s-%d-%d", agentID, evtType, evt.GetTimestamp().GetSeconds(), idx)
}

// insertEvents writes events to the DB with a single multi-row INSERT per chunk. A
// multi-row INSERT is a single atomic statement — on failure nothing in the chunk
// is written — so on error it falls back to per-event inserts, isolating a poison
// event (e.g. an event_type not yet in the events CHECK constraint) to itself
// instead of dropping the whole chunk (matching the old per-event behavior).
//
// 戻り値は**送り直せば書ける見込みのある失敗**（DB に届かない・止まっている）。
// そのときは残りのチャンクも試さずに返す（同じ理由で落ちるだけなので）。
// 書いた分は書いたままなので、送り直しで前のチャンクが二重に入ることがある。
func (s *Server) insertEvents(ctx context.Context, agentID, tenantID string, prepped []preppedEvent) error {
	for start := 0; start < len(prepped); start += eventInsertChunk {
		end := start + eventInsertChunk
		if end > len(prepped) {
			end = len(prepped)
		}
		chunk := prepped[start:end]
		if err := s.insertEventsChunk(ctx, agentID, tenantID, chunk); err != nil {
			if isTransientInsertError(err) {
				slog.Warn("イベントの保存に失敗しました（DB に届きません）",
					"agent", agentID, "count", len(chunk), "error", err)
				return &unsavedEventsError{err: err, unsaved: len(prepped) - start}
			}
			slog.Warn("イベントの一括挿入に失敗、個別挿入にフォールバックします",
				"agent", agentID, "count", len(chunk), "error", err)
			tried := 0
			_, transient := insertEventsOneByOne(ctx, agentID, chunk, func(ctx context.Context, p preppedEvent) error {
				tried++
				var e error
				if tenantID != "" {
					_, e = s.pool.Exec(ctx, insertEventWithTenantSQL, p.evtTime, agentID, p.evtType, p.raw, p.eventID, tenantID)
				} else {
					_, e = s.pool.Exec(ctx, insertEventSQL, p.evtTime, agentID, p.evtType, p.raw, p.eventID)
				}
				return e
			})
			if transient != nil {
				// 落ちた 1 件とその後ろは書いていない。
				return &unsavedEventsError{err: transient, unsaved: len(prepped) - start - tried + 1}
			}
		}
	}
	return nil
}

// unsavedEventsError は、一時的な失敗で書けなかったイベントの数を持つ。
// 送り直さない古い agent の分を数えるのに使う（publishEventBatch）。
type unsavedEventsError struct {
	err     error
	unsaved int
}

func (e *unsavedEventsError) Error() string { return e.err.Error() }
func (e *unsavedEventsError) Unwrap() error { return e.err }

// isTransientInsertError は、送り直せば書ける見込みのある失敗かを返す。
//
// PostgreSQL が答えた失敗のうち、接続（08）・資源（53）・運用者の介入（57。
// statement_timeout の 57014 と停止の 57P01 を含む）・システム（58）・
// 取り消し（40。直列化の失敗とデッドロック）は一時的とみなす。それ以外
// （22 の値の形・23 の制約など）は**送り直しても同じ答えになる**ので捨てて
// 数える —— 送り直させると、その通が先頭に居座って端末の送信が止まる。
// PostgreSQL の答えでない失敗（接続できない・プールが閉じた・時間切れ）は
// 一時的とみなす。
func isTransientInsertError(err error) bool {
	if err == nil {
		return false
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		if len(pgErr.Code) < 2 {
			return false
		}
		switch pgErr.Code[:2] {
		case "08", "53", "57", "58", "40":
			return true
		}
		return false
	}
	return true
}

// insertEventsOneByOne は一括挿入に落ちたチャンクを 1 件ずつ書き直し、
// **それでも書けなかった件数**と、そのうち一時的な失敗（isTransientInsertError）が
// あればその 1 つを返す。一時的な失敗が出たら残りは試さない（呼び手は通ごと
// 送り直させる）。
//
// 書けなかった 1 件ずつを `edr_ingestion_event_insert_failures_total` に数える。
// ★**形が悪くて落ちたイベントは戻らない。** 受領通知を求めない古い agent は
// Send が成功した時点で手放すので、ログの 1 行だけでは「DB が止まっていた間の分が消えた」ことが外から
// 見えなかった（警報 EDRIngestionEventWritesFailing が読む）。
//
// insert は 1 件を書く関数。DB を持たない試験から失敗を差し込めるように分けてある。
func insertEventsOneByOne(ctx context.Context, agentID string, chunk []preppedEvent, insert func(context.Context, preppedEvent) error) (int, error) {
	lost := 0
	for _, p := range chunk {
		if e := insert(ctx, p); e != nil {
			if isTransientInsertError(e) {
				slog.Warn("イベントの保存に失敗しました（DB に届きません）。送り直しを待ちます", "agent", agentID, "type", p.evtType, "error", e)
				return lost, e
			}
			lost++
			metrics.IngestionEventInsertFailures.Inc()
			slog.Warn("イベントのDB保存に失敗しました（このイベントは失われます）", "agent", agentID, "type", p.evtType, "error", e)
		}
	}
	return lost, nil
}

// persistToDB は端末のテナントを引いて events へ書く。
//
// **テナントを引けなければ書かずにエラーを返す**（B16）。既定テナントへ
// 書くと、別テナントの端末のイベントが既定テナントの利用者に見える。
// 呼び手（publishEventBatch）は、送り直す agent ならそのエラーで
// ストリームを Unavailable で閉じ（端末が送り直す）、送り直さない古い agent
// なら失った件数を `edr_ingestion_event_insert_failures_total` に数える。
func (s *Server) persistToDB(ctx context.Context, agentID string, prepped []preppedEvent) error {
	tenant, err := s.resolveTenant(ctx, agentID)
	if err != nil {
		return err
	}
	insert := s.insertEvents
	if s.insertForTenant != nil {
		insert = s.insertForTenant
	}
	if err := insert(ctx, agentID, tenant, prepped); err != nil {
		return err
	}
	if s.pool != nil {
		s.insertDeviceEvents(ctx, agentID, prepped)
	}
	return nil
}

// tenantLookupError は、端末のテナントを DB に聞けなかったこと。
// 「テナントが無い」とは別物で、この通は書かずに断る（persistToDB）。
type tenantLookupError struct {
	agentID string
	err     error
}

func (e *tenantLookupError) Error() string {
	return fmt.Sprintf("端末 %s のテナントを引けませんでした: %v", e.agentID, e.err)
}
func (e *tenantLookupError) Unwrap() error { return e.err }

// resolveTenant returns the tenant the agent belongs to, or "" when the agent
// has none (no agents row, or the row carries no tenant). It returns an error
// when the agents table could not be read — that is **not** "no tenant".
//
// **"" は「既定テナントに落ちる」を意味します。** 呼び出し側は列を省いて
// INSERT し、`events.tenant_id` の DEFAULT（migration 468）が受けます。
// 読み出し側のビュー（migration 469）もテナントの無い行を既定テナントとして
// 読むので、**テナントを持たない agents 行**の端末はそこへ入るのが一貫した
// 扱いです。agents 行が無い端末も同じ落ち先です（その端末はどのテナントの
// ものでもないので、取り違えではない）。どちらも Warn と計器で残します。
//
// **聞けなかったときは "" を返しません**（B16）。以前は一時エラー（接続断・
// 時間切れ・再起動中）でも "" を返して 5 分間キャッシュしたので、その端末の
// イベントが黙って既定テナントへ書かれていました。聞けなかったことは
// キャッシュしないので、次の通で引き直します。
func (s *Server) resolveTenant(ctx context.Context, agentID string) (string, error) {
	if s.pool == nil && s.tenantLookup == nil {
		return "", nil
	}
	if v, ok := s.tenants.Load(agentID); ok {
		if e, ok := v.(tenantCacheEntry); ok && time.Since(e.at) < tenantCacheTTL {
			return e.tenant, nil
		}
	}

	lookup := s.lookupAgentTenant
	if s.tenantLookup != nil {
		lookup = s.tenantLookup
	}
	t, err := lookup(ctx, agentID)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		metrics.IngestionTenantLookupFailures.WithLabelValues("no_agent_row").Inc()
		slog.Warn("端末の agents 行がありません。イベントは既定テナントに入ります",
			"agent", agentID)
		s.tenants.Store(agentID, tenantCacheEntry{at: time.Now()})
		return "", nil
	case err != nil:
		reason := "db_error"
		if isTransientInsertError(err) {
			reason = "db_unavailable"
		}
		metrics.IngestionTenantLookupFailures.WithLabelValues(reason).Inc()
		slog.Warn("端末のテナントを引けませんでした。この通は書かずに断ります（既定テナントへは書きません）",
			"agent", agentID, "reason", reason, "error", err)
		// キャッシュしない。次の通（送り直し）で引き直す。
		return "", &tenantLookupError{agentID: agentID, err: err}
	}

	tenant := ""
	if t != nil {
		tenant = *t
	} else {
		metrics.IngestionTenantLookupFailures.WithLabelValues("no_tenant").Inc()
		slog.Warn("端末の agents 行にテナントがありません。イベントは既定テナントに入ります",
			"agent", agentID)
	}
	s.tenants.Store(agentID, tenantCacheEntry{tenant: tenant, at: time.Now()})
	return tenant, nil
}

// lookupAgentTenant は agents 表から端末のテナントを引く。行はあるが
// テナントを持たないときは (nil, nil)、行が無いときは pgx.ErrNoRows。
func (s *Server) lookupAgentTenant(ctx context.Context, agentID string) (*string, error) {
	var t *string
	if err := s.pool.QueryRow(ctx,
		`SELECT tenant_id::text FROM agents WHERE id = $1::uuid`, agentID).Scan(&t); err != nil {
		return nil, err
	}
	return t, nil
}

// deviceEventRow is one parsed "device_event:" envelope, ready for the
// device_events side table.
type deviceEventRow struct {
	evtTime    time.Time
	action     string
	deviceID   string
	deviceName string
	deviceType string
	vendorID   string
	productID  string
	raw        []byte
}

// deviceEventActions are the only values the device_events.action CHECK
// constraint accepts. Anything else is dropped before it reaches the DB: a
// rejected row would fail the whole multi-row statement, so filtering here keeps
// one odd agent payload from taking the batch's other rows down with it.
var deviceEventActions = map[string]bool{"connected": true, "disconnected": true}

// parseDeviceEvent decodes the inner JSON of a "device_event:" envelope
// ({action, device_id, name, vendor_id, product_id, type}) into a row. ok is
// false when the payload cannot satisfy the table's NOT NULL / CHECK constraints,
// so the caller can skip it rather than let the insert fail.
//
// Pure (no I/O) so the field mapping — the agent's "name"/"type" become
// device_name/device_type — is unit-tested directly.
func parseDeviceEvent(raw []byte, evtTime time.Time) (deviceEventRow, bool) {
	var p struct {
		Action    string `json:"action"`
		DeviceID  string `json:"device_id"`
		Name      string `json:"name"`
		VendorID  string `json:"vendor_id"`
		ProductID string `json:"product_id"`
		Type      string `json:"type"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return deviceEventRow{}, false
	}
	if !deviceEventActions[p.Action] || p.DeviceID == "" {
		return deviceEventRow{}, false
	}
	return deviceEventRow{
		evtTime:    evtTime,
		action:     p.Action,
		deviceID:   p.DeviceID,
		deviceName: p.Name,
		deviceType: p.Type,
		vendorID:   p.VendorID,
		productID:  p.ProductID,
		raw:        raw,
	}, true
}

const insertDeviceEventSQL = `INSERT INTO device_events
    (agent_id, action, device_id, device_name, device_type, vendor_id, product_id, raw_data, created_at)
    VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9)`

// insertDeviceEvents mirrors removable-device events into the device_events side
// table, which the XDR engine correlates as endpoint activity and the device API
// serves. Detection already fires on these events (they reach the rules through
// the normal events path); this fills the table that was created for them but
// never written to, so the XDR endpoint dimension was always empty.
//
// Cheap by construction: the loop only allocates when a batch actually carries a
// device_event, which is a plug/unplug — rare next to process/file/network
// telemetry. A failure here is logged and swallowed: the events table and the
// detection path have already succeeded, and losing a correlation row must not
// fail the ingest of the batch.
//
// created_at is the event's own timestamp rather than the column default: agents
// replay their ring buffer after a reconnect, and stamping those with NOW() would
// place a USB insertion at the wrong time in the XDR timeline.
func (s *Server) insertDeviceEvents(ctx context.Context, agentID string, prepped []preppedEvent) {
	var rows []deviceEventRow
	for _, p := range prepped {
		if p.evtType != "device_event" {
			continue
		}
		if row, ok := parseDeviceEvent(p.raw, p.evtTime); ok {
			rows = append(rows, row)
		} else {
			slog.Warn("device_event のペイロードが不正なため device_events への保存をスキップします",
				"agent", agentID)
		}
	}
	for _, r := range rows {
		if _, err := s.pool.Exec(ctx, insertDeviceEventSQL,
			agentID, r.action, r.deviceID,
			nullIfEmpty(r.deviceName), nullIfEmpty(r.deviceType),
			nullIfEmpty(r.vendorID), nullIfEmpty(r.productID),
			r.raw, r.evtTime,
		); err != nil {
			slog.Warn("device_events への保存に失敗しました",
				"agent", agentID, "device", r.deviceID, "error", err)
		}
	}
}

// nullIfEmpty stores NULL rather than "" for absent optional device attributes,
// so consumers can distinguish "not reported" from "reported as empty".
func nullIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// insertEventsChunk executes one multi-row INSERT for chunk.
func (s *Server) insertEventsChunk(ctx context.Context, agentID, tenantID string, chunk []preppedEvent) error {
	if len(chunk) == 0 {
		return nil
	}
	query, args := buildEventsInsert(agentID, tenantID, chunk)
	_, err := s.pool.Exec(ctx, query, args...)
	return err
}

// buildEventsInsert builds a multi-row INSERT for chunk. Parameter binding is
// identical to the single-row path ($N, $N::uuid, $N, $N::jsonb) so pgx encodes
// each value exactly as before. Pure (no I/O) so it is unit-tested directly.
// tenantID が空なら tenant_id 列を書かず、DEFAULT（既定テナント）に落とす。
// 空文字を `$n::uuid` に渡すと 22P02 でバッチ丸ごと落ちるので、**列ごと外す**。
func buildEventsInsert(agentID, tenantID string, chunk []preppedEvent) (string, []any) {
	var sb strings.Builder
	perRow := 5
	if tenantID != "" {
		perRow = 6
	}
	if perRow == 6 {
		sb.WriteString("INSERT INTO events (time, agent_id, event_type, raw_data, event_id, tenant_id) VALUES ")
	} else {
		sb.WriteString("INSERT INTO events (time, agent_id, event_type, raw_data, event_id) VALUES ")
	}
	args := make([]any, 0, len(chunk)*perRow)
	for i, p := range chunk {
		if i > 0 {
			sb.WriteByte(',')
		}
		n := i * perRow
		if perRow == 6 {
			fmt.Fprintf(&sb, "($%d, $%d::uuid, $%d, $%d::jsonb, $%d::uuid, $%d::uuid)", n+1, n+2, n+3, n+4, n+5, n+6)
			args = append(args, p.evtTime, agentID, p.evtType, p.raw, p.eventID, tenantID)
			continue
		}
		fmt.Fprintf(&sb, "($%d, $%d::uuid, $%d, $%d::jsonb, $%d::uuid)", n+1, n+2, n+3, n+4, n+5)
		args = append(args, p.evtTime, agentID, p.evtType, p.raw, p.eventID)
	}
	return sb.String(), args
}

// NormalizedEvent is the canonical event format published to NATS JetStream.
// This is the single shared schema between the ingestion and detection services.
type NormalizedEvent struct {
	AgentID  string `json:"agent_id"`
	Hostname string `json:"hostname"`
	Platform string `json:"platform"`
	Type     string `json:"type"`
	// EventID is the events.event_id of the row this event was persisted as, so a
	// detection built from it can record which evidence it fired on. Omitted (and
	// therefore empty on the consumer side) only by producers older than this
	// field; consumers must treat "" as "unknown", never as an error.
	EventID   string          `json:"event_id,omitempty"`
	Timestamp time.Time       `json:"timestamp"`
	Data      json.RawMessage `json:"data"`
}

func (s *Server) marshalEventPayload(agentID, platform, evtType, eventID string, evt *v1.Event) ([]byte, error) {
	// Use normalizeEventData (flat key/value form) instead of json.Marshal(evt)
	// (proto oneof wrapper). The detection engine's mergeProtoEvent can then
	// surface inner fields like .query, .path, .dst_ip directly in the flat
	// map fed to IOCMatcher / Sigma — no need to traverse the Payload.Dns /
	// Payload.File wrapper. This also keeps NATS payload identical to what
	// we persist in events.raw_data, so debugging is symmetrical.
	payload := normalizeEventData(evt)

	hostname := ""
	if v, ok := s.hostnames.Load(agentID); ok {
		hostname, _ = v.(string)
	}

	// Use the promoted evtType (e.g. "memory"/"process_block"/"file" derived from
	// the encoded "<type>:<uuid>:<json>" ID), NOT the raw proto type — which is
	// EVENT_TYPE_LOG ("") for those encoded findings. The detection engine
	// discriminates on this Type (e.g. the memory→T1055 alert path), so it must
	// match the DB event_type and the NATS topic.
	ne := NormalizedEvent{
		AgentID:   agentID,
		Hostname:  hostname,
		Platform:  platform,
		Type:      evtType,
		EventID:   eventID,
		Timestamp: evt.GetTimestamp().AsTime(),
		Data:      payload,
	}
	return json.Marshal(ne)
}

// publishEvent publishes to JetStream with a message-ID for deduplication.
// Falls back to plain NATS publish if JetStream is unavailable.
func (s *Server) publishEvent(topic string, data []byte, msgID string) {
	if s.js != nil {
		_, err := s.js.Publish(topic, data, nats.MsgId(msgID))
		if err == nil {
			return
		}
		slog.Warn("JetStream publish失敗、通常publishにフォールバック", "topic", topic, "error", err)
	}
	// Fallback
	if err := s.nats.Publish(topic, data); err != nil {
		slog.Warn("NATS publish失敗", "topic", topic, "error", err)
	}
}

// ─── Command conversion ───────────────────────────────────────

// commandToProto converts an internal Command to a proto ServerCommand.
//
// ペイロードの JSON が壊れていたら nil を返す。以前は json.Unmarshal の
// 戻り値を捨てていたため、パースに失敗するとゼロ値のまま proto を組み立てて
// エージェントへ送っていた。害が具体的なのは kill_process で、**PID 0 の
// プロセス終了コマンド**がそのまま端末に届く。quarantine_file も同様に
// 空パスで飛ぶ。呼び出し側 (Dequeue のループ) は既に nil を読み飛ばすので、
// 送らないのが安全側。
// allowIPs は隔離コマンドにだけ載る。空なら従来どおり EDR サーバとループバック
// だけが残る。
func commandToProto(cmd *Command, allowIPs []string) *v1.ServerCommand {
	sc := &v1.ServerCommand{CommandId: cmd.ID}

	switch cmd.Type {
	case "isolate":
		var p struct {
			Reason  string `json:"reason"`
			AlertID string `json:"alert_id"`
		}
		if err := json.Unmarshal(cmd.Payload, &p); err != nil {
			slog.Warn("コマンドペイロードの JSON が不正です(送信しません)",
				"command_id", cmd.ID, "type", cmd.Type, "error", err)
			return nil
		}
		sc.Command = &v1.ServerCommand_Isolate{
			Isolate: &v1.IsolateCommand{
				Reason:   p.Reason,
				AlertId:  p.AlertID,
				AllowIps: allowIPs,
			},
		}

	case "unisolate":
		var p struct {
			Reason string `json:"reason"`
		}
		if err := json.Unmarshal(cmd.Payload, &p); err != nil {
			slog.Warn("コマンドペイロードの JSON が不正です(送信しません)",
				"command_id", cmd.ID, "type", cmd.Type, "error", err)
			return nil
		}
		sc.Command = &v1.ServerCommand_Unisolate{
			Unisolate: &v1.UnisolateCommand{Reason: p.Reason},
		}

	case "kill_process":
		var p struct {
			PID    uint32 `json:"pid"`
			Reason string `json:"reason"`
		}
		if err := json.Unmarshal(cmd.Payload, &p); err != nil {
			slog.Warn("コマンドペイロードの JSON が不正です(送信しません)",
				"command_id", cmd.ID, "type", cmd.Type, "error", err)
			return nil
		}
		sc.Command = &v1.ServerCommand_KillProcess{
			KillProcess: &v1.KillProcessCommand{Pid: p.PID, Reason: p.Reason},
		}

	case "quarantine_file":
		var p struct {
			Path    string `json:"path"`
			AlertID string `json:"alert_id"`
		}
		if err := json.Unmarshal(cmd.Payload, &p); err != nil {
			slog.Warn("コマンドペイロードの JSON が不正です(送信しません)",
				"command_id", cmd.ID, "type", cmd.Type, "error", err)
			return nil
		}
		sc.Command = &v1.ServerCommand_QuarantineFile{
			QuarantineFile: &v1.QuarantineFileCommand{Path: p.Path, AlertId: p.AlertID},
		}

	case "restore_file":
		var p struct {
			QuarantineID string `json:"quarantine_id"`
			RestorePath  string `json:"restore_path"`
		}
		if err := json.Unmarshal(cmd.Payload, &p); err != nil {
			slog.Warn("コマンドペイロードの JSON が不正です(送信しません)",
				"command_id", cmd.ID, "type", cmd.Type, "error", err)
			return nil
		}
		sc.Command = &v1.ServerCommand_RestoreFile{
			RestoreFile: &v1.RestoreFileCommand{QuarantineId: p.QuarantineID, RestorePath: p.RestorePath},
		}

	case "scan":
		var p struct {
			ScanType string `json:"scan_type"`
			Target   string `json:"target"`
		}
		if err := json.Unmarshal(cmd.Payload, &p); err != nil {
			slog.Warn("コマンドペイロードの JSON が不正です(送信しません)",
				"command_id", cmd.ID, "type", cmd.Type, "error", err)
			return nil
		}
		scanType := v1.ScanCommand_SCAN_TYPE_FULL_DISK
		if p.ScanType == "file" {
			scanType = v1.ScanCommand_SCAN_TYPE_FILE
		} else if p.ScanType == "memory" {
			scanType = v1.ScanCommand_SCAN_TYPE_MEMORY
		}
		sc.Command = &v1.ServerCommand_Scan{
			Scan: &v1.ScanCommand{Type: scanType, Target: p.Target},
		}

	case "reload_config":
		sc.Command = &v1.ServerCommand_ReloadConfig{
			ReloadConfig: &v1.ReloadConfigCommand{},
		}

	case "live_response_start":
		// Reuse CollectArtifactCommand (type=LOGS) as a carrier for live response session info.
		// The agent decodes the target field as LiveResponseStartPayload JSON.
		targetJSON, _ := json.Marshal(cmd.Payload)
		sc.Command = &v1.ServerCommand_CollectArtifact{
			CollectArtifact: &v1.CollectArtifactCommand{
				Type:   v1.CollectArtifactCommand_ARTIFACT_TYPE_LOGS,
				Target: string(targetJSON),
			},
		}

	case "apply_policy":
		// Carry the full policy JSON in CollectArtifactCommand.Target.
		// ARTIFACT_TYPE_UNSPECIFIED (0) is the sentinel meaning "apply_policy", and
		// the agent narrows it further by the presence of "policy_id".
		//
		// This comment used to claim the payload carries a "type":"apply_policy"
		// field for disambiguation. It never has — store.ApplyPolicyPayload is
		// {agent_id, policy_id, scan_interval_min, enabled_modules}
		// (cpu_limit_pct rode along until order 31 removed it, 2026-11-18)
		// and has no "type" key at all. The agent looked for a marker that was
		// never sent, fell through to a generic artifact collection, and dropped
		// the command; policy push had therefore never worked on any endpoint.
		// A comment describing a contract nobody implements is worse than none:
		// it makes the reader stop looking.
		sc.Command = &v1.ServerCommand_CollectArtifact{
			CollectArtifact: &v1.CollectArtifactCommand{
				Type:   v1.CollectArtifactCommand_ARTIFACT_TYPE_UNSPECIFIED,
				Target: string(cmd.Payload),
			},
		}

	case "forensics_job":
		// フォレンジックのジョブ。payload は {"type":"forensics_job","job_id",
		// "job_type","process_id"} で、端末は "type" で見分ける
		// （agent/internal/transport/grpc_client.go の ForensicsJobPayload）。
		sc.Command = &v1.ServerCommand_CollectArtifact{
			CollectArtifact: &v1.CollectArtifactCommand{
				Type:   v1.CollectArtifactCommand_ARTIFACT_TYPE_UNSPECIFIED,
				Target: string(cmd.Payload),
			},
		}

	case "rules_available":
		// cert_renew と同じ運び方（CollectArtifact の Target に JSON）。
		// **proto を足さない** —— 足すと、古いエージェントが知らない
		// フィールドを受け取ることになり、配布と版の整合を取る相手が
		// 増えます。payload は {"type":"rules_available",
		// "rule_bundle_version":"..."} で、端末は "type" で見分けます。
		sc.Command = &v1.ServerCommand_CollectArtifact{
			CollectArtifact: &v1.CollectArtifactCommand{
				Type:   v1.CollectArtifactCommand_ARTIFACT_TYPE_LOGS,
				Target: string(cmd.Payload),
			},
		}

	case "cert_renew":
		// Carry the renewal token JSON in CollectArtifactCommand.Target.
		// The payload JSON is {"type":"cert_renew","renewal_token":"<token>"}.
		// Agent identifies this case by the "type" key inside the JSON.
		sc.Command = &v1.ServerCommand_CollectArtifact{
			CollectArtifact: &v1.CollectArtifactCommand{
				Type:   v1.CollectArtifactCommand_ARTIFACT_TYPE_UNSPECIFIED,
				Target: string(cmd.Payload),
			},
		}

	default:
		return nil
	}

	return sc
}

// ─── Helpers ──────────────────────────────────────────────────

// extractAgentIDFromCert reads the agent ID from the mTLS peer certificate CN.
// Falls back to gRPC metadata header "x-agent-id" for insecure (non-TLS) mode.
func extractAgentIDFromCert(ctx context.Context) string {
	p, ok := peer.FromContext(ctx)
	if ok {
		if tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo); ok {
			state := tlsInfo.State
			if state.HandshakeComplete && len(state.PeerCertificates) > 0 {
				return state.PeerCertificates[0].Subject.CommonName
			}
		}
	}
	// Fallback: read agent ID from gRPC metadata (insecure / dev mode)
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		if vals := md.Get("x-agent-id"); len(vals) > 0 && vals[0] != "" {
			return vals[0]
		}
	}
	return ""
}

// eventTypeByIDPrefix maps a log-style event's ID prefix to the canonical
// event_type. Kept as data rather than a switch so producibleEventTypes can
// enumerate the result set — the constraint gate in
// event_type_constraint_test.go needs the full set, and a switch cannot be
// enumerated. Order is irrelevant: no prefix is a prefix of another.
var eventTypeByIDPrefix = []struct{ prefix, evtType string }{
	{"fim_change:", "file"},
	{"process_stats:", "process_stats"},
	{"process_block:", "process_block"},
	{"memory:", "memory"},
	{"credential_access:", "credential_access"},
	{"host_integrity:", "host_integrity"},
	{"create_remote_thread:", "create_remote_thread"},
	{"tls_handshake:", "tls_handshake"},
	{"ps_module:", "ps_module"},
	{"pipe_created:", "pipe_created"},
	{"wmi_activity:", "wmi_activity"},
	{"eventlog_cleared:", "eventlog_cleared"},
	{"service_installed:", "service_installed"},
	{"device_event:", "device_event"},
	{"tamper:", "tamper"},
}

// promoteEventType resolves the canonical event_type for an incoming event.
// Most events carry it in the proto type enum, but log-style findings arrive as
// EVENT_TYPE_LOG ("") with the real type and payload encoded in the ID as
// "<type>:<uuid>:<json>". Without promotion these stay "" and are silently
// dropped — the class of gap found 2026-06-19 (process_block) — so the mapping
// lives in one pure, testable place shared by ingestion and the E2E oracle.
func promoteEventType(evt *v1.Event) string {
	if t := eventTypeString(evt.GetType()); t != "" {
		return t
	}
	id := evt.GetId()
	for _, m := range eventTypeByIDPrefix {
		if strings.HasPrefix(id, m.prefix) {
			return m.evtType
		}
	}
	return ""
}

// producibleEventTypes is every value promoteEventType can return, derived from
// its two sources rather than restated: the proto enum (via eventTypeString) and
// eventTypeByIDPrefix. Every one of these must be permitted by the
// events_event_type_check constraint or the INSERT is rejected with 23514 —
// see event_type_constraint_test.go, which enforces exactly that.
func producibleEventTypes() []string {
	seen := make(map[string]bool)
	for v := range v1.EventType_name {
		if t := eventTypeString(v1.EventType(v)); t != "" {
			seen[t] = true
		}
	}
	for _, m := range eventTypeByIDPrefix {
		seen[m.evtType] = true
	}
	out := make([]string, 0, len(seen))
	for t := range seen {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

func eventTypeString(t v1.EventType) string {
	switch t {
	case v1.EventType_EVENT_TYPE_PROCESS:
		return "process"
	case v1.EventType_EVENT_TYPE_FILE:
		return "file"
	case v1.EventType_EVENT_TYPE_NETWORK:
		return "network"
	case v1.EventType_EVENT_TYPE_NETWORK_CLOSE:
		// 接続の終わり。network とは別の種別にして、1 接続 1 件で数える検知
		// （RDP ブルートフォースの件数ルール・ビーコン・画面の件数）に入れない。
		// 読むのは通信量を見る検知だけ（detection の exfilVol）。
		return "network_close"
	case v1.EventType_EVENT_TYPE_DNS:
		return "dns"
	case v1.EventType_EVENT_TYPE_REGISTRY:
		return "registry"
	case v1.EventType_EVENT_TYPE_AUTH:
		return "auth"
	case v1.EventType_EVENT_TYPE_IMAGE_LOAD:
		return "image_load"
	case v1.EventType_EVENT_TYPE_SCRIPT:
		return "script"
	default:
		return ""
	}
}

func platformString(p v1.Platform) string {
	switch p {
	case v1.Platform_PLATFORM_LINUX:
		return "linux"
	case v1.Platform_PLATFORM_WINDOWS:
		return "windows"
	case v1.Platform_PLATFORM_DARWIN:
		return "darwin"
	default:
		return "unknown"
	}
}

func generateID() string {
	return uuid.New().String()
}

// normalizeEventData は、イベントの中身を平らな JSON にし、コマンドに書かれた秘密の
// 値を伏せて返す。events への保存と NATS への配信（＝検知・アラート）は、どちらも
// この戻り値だけを使う。
func normalizeEventData(evt *v1.Event) []byte {
	return redact.JSON(flattenEventData(evt))
}

// flattenEventData extracts the event payload into a flat JSON object
// with snake_case keys so the frontend can query and display it directly.
// ★秘密を伏せていない。normalizeEventData 以外から呼ばないこと。
func flattenEventData(evt *v1.Event) []byte {
	var m map[string]interface{}

	switch evt.GetType() {
	case v1.EventType_EVENT_TYPE_NETWORK, v1.EventType_EVENT_TYPE_NETWORK_CLOSE:
		n := evt.GetNetwork()
		if n == nil {
			m = map[string]interface{}{}
			break
		}
		dir := "outbound"
		if n.GetDirection() == v1.NetworkEvent_NETWORK_DIRECTION_INBOUND {
			dir = "inbound"
		}
		m = map[string]interface{}{
			"src_ip":       n.GetSrcIp(),
			"src_port":     n.GetSrcPort(),
			"dst_ip":       n.GetDstIp(),
			"dst_port":     n.GetDstPort(),
			"protocol":     n.GetProtocol(),
			"direction":    dir,
			"bytes_sent":   n.GetBytesSent(),
			"bytes_recv":   n.GetBytesRecv(),
			"pid":          n.GetPid(),
			"process_name": n.GetProcessName(),
			"state":        "ESTABLISHED",
		}
		// 接続の終わり。bytes_sent / bytes_recv はこの接続の合計（1 回だけ届く）。
		if evt.GetType() == v1.EventType_EVENT_TYPE_NETWORK_CLOSE {
			m["state"] = "CLOSED"
			// 通信量はこの長さの間の合計。持ち出しの検知が窓へ配分するのに使う。
			if d := n.GetDurationMs(); d > 0 {
				m["duration_ms"] = d
			}
		}
		if v := n.GetUsername(); v != "" {
			m["username"] = v
		}
		// 接続元プロセスの実行ファイルのフルパス（1.4.32 以降の agent）。
		// process_name（Linux の comm）は詐称できるので、除外判定はこちらで行う。
		if v := n.GetImagePath(); v != "" {
			m["image_path"] = v
		}
		if h := n.GetHostname(); h != "" {
			m["hostname"] = h
		}
		if cc := n.GetCountryCode(); cc != "" {
			m["country_code"] = cc
		}
		if n.GetIsEncrypted() {
			m["is_encrypted"] = true
		}
		// Surface the agent-side threat-intel verdict so it is not silently dropped.
		if ti := n.GetThreatIntel(); ti != nil && ti.GetMatched() {
			m["threat_intel_matched"] = true
			m["threat_intel_source"] = ti.GetSource()
			m["threat_intel_category"] = ti.GetCategory()
			m["threat_intel_confidence"] = ti.GetConfidence()
		}
	case v1.EventType_EVENT_TYPE_PROCESS:
		p := evt.GetProcess()
		if p == nil {
			m = map[string]interface{}{}
			break
		}
		m = map[string]interface{}{
			"process_name": p.GetProcessName(),
			"pid":          p.GetPid(),
			"ppid":         p.GetPpid(),
			"command_line": p.GetCommandLine(),
			"image_path":   p.GetImagePath(),
			"username":     p.GetUsername(),
			"action":       processActionString(p.GetAction()),
		}
		addHashes(m, p.GetHashes())
		// PE VERSIONINFO — only emit keys the agent actually populated (Windows,
		// best-effort). The alias layer maps these onto the Sysmon Sigma names
		// OriginalFileName/Description/Product/Company that renamed-binary and
		// LOLBin process_creation rules select on.
		if v := p.GetOriginalFileName(); v != "" {
			m["original_file_name"] = v
		}
		if v := p.GetFileDescription(); v != "" {
			m["file_description"] = v
		}
		if v := p.GetProductName(); v != "" {
			m["product_name"] = v
		}
		if v := p.GetCompanyName(); v != "" {
			m["company_name"] = v
		}
		// Token integrity level (Windows) — drives UAC-bypass / privesc rules via
		// the IntegrityLevel alias.
		if v := p.GetIntegrityLevel(); v != "" {
			m["integrity_level"] = v
		}
		// Logon session ID (Windows) — drives elevated-shell rules via LogonId.
		if v := p.GetLogonId(); v != "" {
			m["logon_id"] = v
		}
		// Working directory (Windows) — drives CurrentDirectory rules
		// (LOLBIN Execution From Abnormal Drive, P4-38). Empty means the agent
		// could not read it (short-lived process); leave the key absent so the
		// rule's `CurrentDirectory: null` filter applies.
		if v := p.GetCurrentDirectory(); v != "" {
			m["current_directory"] = v
		}
		// The parent, resolved on the endpoint while it was still alive. Only
		// emitted when the agent could name it: an absent parent is absent, not
		// an empty string, so a reader can tell "unknown" from "no parent".
		if v := p.GetParentName(); v != "" {
			m["parent_name"] = v
		}
		if v := p.GetParentImage(); v != "" {
			m["parent_image"] = v
		}
		// 祖先の系統。**深さ 1 の親では区別できない誤検知**を落とすための
		// 材料 (SSM の IMDS アクセスは curl の 3 段上にしか SSM が出ない)。
		//
		// `env_vars` / `environment` と同じ形で、配列と**結合した文字列**の
		// 両方を書く。Sigma が `contains` で見るのは後者で、前者は画面と
		// 調査のためのもの。片方だけにするとどちらかが使えない。
		if anc := p.GetAncestorImages(); len(anc) > 0 {
			m["ancestor_images"] = anc
			m["ancestry"] = strings.Join(anc, " ")
		}
		// Containment. Only emitted for a process actually in a container, so
		// privileged/host_network are absent rather than false for the host's
		// own processes — "not privileged" and "not in a container" are
		// different facts, and cloudruntime filters on the flags being true.
		if id := p.GetContainerId(); id != "" {
			m["container_id"] = id
			m["privileged"] = p.GetContainerPrivileged()
			m["host_network"] = p.GetContainerHostNetwork()
		}
		// Suspicious environment variables (LD_PRELOAD etc.) for dynamic-linker
		// hijacking detection. `environment` is the joined form Sigma rules match.
		if env := p.GetEnvVars(); len(env) > 0 {
			m["env_vars"] = env
			m["environment"] = strings.Join(env, " ")
		}
	case v1.EventType_EVENT_TYPE_FILE:
		// FIM events from the SHA-256 polling collector encode their payload as
		// "fim_change:<uuid>:<json>" in the event ID field rather than using the
		// proto File oneof. Detect and unpack them first.
		if strings.HasPrefix(evt.GetId(), "fim_change:") {
			parts := strings.SplitN(evt.GetId(), ":", 3)
			if len(parts) == 3 {
				var fimPayload map[string]interface{}
				if err := json.Unmarshal([]byte(parts[2]), &fimPayload); err == nil {
					m = fimPayload
					break
				}
			}
		}
		f := evt.GetFile()
		if f == nil {
			m = map[string]interface{}{}
			break
		}
		m = map[string]interface{}{
			"path":         f.GetPath(),
			"old_path":     f.GetOldPath(),
			"operation":    f.GetAction().String(),
			"process_name": f.GetProcessName(),
			"pid":          f.GetPid(),
			"file_size":    f.GetFileSize(),
		}
		// 操作した利用者。**空のキーは出さない。**
		//
		// 検知側 (detection の checkUEBAAnomaly) は username の有無で
		// 「誰の振る舞いか分かるイベントか」を判定するので、空文字を入れると
		// 「不明」ではなく「空という名の利用者」として数え始める。
		// 取れないとき (inotify 経路 / Windows / macOS) はキーごと出さない。
		if v := f.GetUsername(); v != "" {
			m["username"] = v
		}
		addHashes(m, f.GetHashes())
		// Surface the agent-side YARA verdict so on-endpoint malware hits are not dropped.
		if f.GetYaraMatched() {
			m["yara_matched"] = true
			if ids := f.GetYaraRuleIds(); len(ids) > 0 {
				m["yara_rule_ids"] = ids
			}
		}
	case v1.EventType_EVENT_TYPE_DNS:
		d := evt.GetDns()
		if d == nil {
			m = map[string]interface{}{}
			break
		}
		m = map[string]interface{}{
			"query":        d.GetQuery(),
			"query_type":   d.GetQueryType(),
			"answers":      d.GetAnswers(),
			"process_name": d.GetProcessName(),
			"pid":          d.GetPid(),
		}
		// 問い合わせた利用者。Linux では常に空 (AF_PACKET はプロセスを
		// 観測できない)。Windows / macOS は PID から解決した値が入る。
		if v := d.GetUsername(); v != "" {
			m["username"] = v
		}
		// Surface the agent-side DGA/homograph suspicion flag.
		if d.GetIsSuspicious() {
			m["is_suspicious"] = true
		}
	case v1.EventType_EVENT_TYPE_REGISTRY:
		r := evt.GetRegistry()
		if r == nil {
			m = map[string]interface{}{}
			break
		}
		// Expose under both snake_case and the keyPath/valueName names so the
		// Sigma alias layer maps them onto TargetObject/Details (e.g. the UAC
		// bypass registry-hijack rule).
		m = map[string]interface{}{
			"key_path":     r.GetKeyPath(),
			"keyPath":      r.GetKeyPath(),
			"value_name":   r.GetValueName(),
			"value_data":   r.GetValueData(),
			"operation":    registryActionString(r.GetAction()),
			"pid":          r.GetPid(),
			"process_name": r.GetProcessName(),
		}
		// 書いた利用者（P4-14）。file と同じく**空ならキーごと出さない**。
		// 埋まるのは ETW の経路（EDR_AGENT_ETW=1）だけで、既定の
		// RegNotifyChangeKeyValue は書き手を報告しない。1.4.57 以前の agent も送らない。
		if v := r.GetUsername(); v != "" {
			m["username"] = v
		}
	case v1.EventType_EVENT_TYPE_AUTH:
		a := evt.GetAuth()
		if a == nil {
			m = map[string]interface{}{}
			break
		}
		m = map[string]interface{}{
			"username":       a.GetUsername(),
			"action":         authActionString(a.GetAction()),
			"success":        a.GetSuccess(),
			"source_ip":      a.GetSourceIp(),
			"auth_method":    a.GetAuthMethod(),
			"failure_reason": a.GetFailureReason(),
		}
		// Windows 4624/4625 LogonType — feeds the off-hours-login UEBA feature
		// (alert_pipeline login_hour sample) and Sigma LogonType rules (T1078).
		// Emitted only when present so non-Windows auth events stay unchanged.
		if lt := a.GetLogonType(); lt != "" {
			m["logon_type"] = lt
		}
		// Raw Security-log event id (4624/4625/4634/4672/4765/4766/4768/4769), and
		// the Kerberos service-ticket fields from 4769. Emitted only when present,
		// so an event that is not a Kerberos ticket request has no target_spn key
		// rather than an empty one — the Kerberoasting query can then filter on the
		// key's presence and mean it.
		//
		// event_id は数値で入れる。読む側 (auth_attack / SID-History の門) が
		// toFloat64 を通しており、文字列を受け取らない。
		//
		// Note this is NOT the same as making every `EventID:` Sigma rule live —
		// the alias to the Sigma field name is applied selectively in
		// addPipelineSigmaAliases, for the reason documented there. This map is the
		// honest record of what the agent reported.
		if id := a.GetEventId(); id != 0 {
			m["event_id"] = float64(id)
		}
		if v := a.GetTargetSpn(); v != "" {
			m["target_spn"] = v
		}
		if v := a.GetTicketEncryptionType(); v != "" {
			m["ticket_encryption_type"] = v
		}
	case v1.EventType_EVENT_TYPE_IMAGE_LOAD:
		il := evt.GetImageLoad()
		if il == nil {
			m = map[string]interface{}{}
			break
		}
		// image_loaded/signature_status drive the DLL-sideloading Sigma rule
		// (aliased to ImageLoaded/SignatureStatus).
		m = map[string]interface{}{
			"image_loaded":     il.GetImagePath(),
			"process_name":     il.GetProcessName(),
			"pid":              il.GetPid(),
			"signed":           il.GetSigned(),
			"signature_status": il.GetSignatureStatus(),
			"signer":           il.GetSigner(),
		}
		// 読み込んだ側のプロセスの実体（Sigma の Image）。**空なら鍵ごと出さない。**
		// 1.4.51 以前の agent は送らないので、そのときは検知側が従来どおり
		// process_name から Image を組み立てる（alert_pipeline の Image fallback）。
		// 空文字を入れると「Image が在る」扱いになり、その fallback が止まる。
		if v := il.GetProcessImagePath(); v != "" {
			m["process_image_path"] = v
		}
		// 読み込んだ側の利用者（P4-14）。**空ならキーごと出さない**（file と同じ）。
		// 1.4.57 以前の agent は送らない。
		if v := il.GetUsername(); v != "" {
			m["username"] = v
		}
		addHashes(m, il.GetHashes())
	case v1.EventType_EVENT_TYPE_SCRIPT:
		s := evt.GetScript()
		if s == nil {
			m = map[string]interface{}{}
			break
		}
		// script_block_text drives the malicious-script Sigma rule (aliased to
		// ScriptBlockText). The deobfuscated content reveals intent that a
		// command line alone (e.g. "-enc <base64>") hides.
		m = map[string]interface{}{
			"script_block_text": s.GetContent(),
			"engine":            s.GetEngine(),
			"process_name":      s.GetProcessName(),
			"pid":               s.GetPid(),
			"content_hash":      s.GetContentHash(),
		}
	default:
		// Per-process stats snapshot: "process_stats:<uuid>:<json-array>"
		if strings.HasPrefix(evt.GetId(), "process_stats:") {
			parts := strings.SplitN(evt.GetId(), ":", 3)
			if len(parts) == 3 {
				return []byte(parts[2])
			}
		}
		// Process-block decision: "process_block:<uuid>:<json>" — the inner JSON
		// is {process_name, pid, action, rule_id, rule_name, severity}.
		if strings.HasPrefix(evt.GetId(), "process_block:") {
			parts := strings.SplitN(evt.GetId(), ":", 3)
			if len(parts) == 3 {
				return []byte(parts[2])
			}
		}
		// Memory/injection finding: "memory:<uuid>:<json>" — the inner JSON is
		// {pid, process_name, address, perms, size, unbacked, rwx, reason}.
		if strings.HasPrefix(evt.GetId(), "memory:") {
			parts := strings.SplitN(evt.GetId(), ":", 3)
			if len(parts) == 3 {
				return []byte(parts[2])
			}
		}
		// Credential-access finding: "credential_access:<uuid>:<json>" — the inner
		// JSON is {target_pid, target_image, source_pid, source_image, access_mask,
		// enforced}.
		if strings.HasPrefix(evt.GetId(), "credential_access:") {
			parts := strings.SplitN(evt.GetId(), ":", 3)
			if len(parts) == 3 {
				return []byte(parts[2])
			}
		}
		// Host-integrity finding: "host_integrity:<uuid>:<json>" — the inner JSON
		// is {action, pid, process_name, command_line}. action/process_name/
		// command_line/pid are the same field names process_creation events use,
		// so existing Sigma rules and the field-support gate need no changes.
		if strings.HasPrefix(evt.GetId(), "host_integrity:") {
			parts := strings.SplitN(evt.GetId(), ":", 3)
			if len(parts) == 3 {
				return []byte(parts[2])
			}
		}
		// Remote-thread / injection finding: "create_remote_thread:<uuid>:<json>"
		// — the inner JSON is {source_pid, source_image, target_pid, target_image}.
		if strings.HasPrefix(evt.GetId(), "create_remote_thread:") {
			parts := strings.SplitN(evt.GetId(), ":", 3)
			if len(parts) == 3 {
				return []byte(parts[2])
			}
		}
		// TLS fingerprint finding: "tls_handshake:<uuid>:<json>" — the inner JSON is
		// {dst_ip, dst_port, sni, ja3, ja3s, process_name, pid}. The detection engine
		// matches ja3/ja3s against the C2-framework blocklist.
		if strings.HasPrefix(evt.GetId(), "tls_handshake:") {
			parts := strings.SplitN(evt.GetId(), ":", 3)
			if len(parts) == 3 {
				return []byte(parts[2])
			}
		}
		// PowerShell module-logging (4103) finding: "ps_module:<uuid>:<json>" — the
		// inner JSON is {payload, context_info, pid}. payload/context_info alias to the
		// Sigma Payload/ContextInfo fields the ps_module rules select on.
		if strings.HasPrefix(evt.GetId(), "ps_module:") {
			parts := strings.SplitN(evt.GetId(), ":", 3)
			if len(parts) == 3 {
				return []byte(parts[2])
			}
		}
		// WMI-Activity finding: "wmi_activity:<uuid>:<json>" — the inner JSON uses the
		// SigmaHQ wmi_event field names (event_type, operation, user, query, consumer,
		// name, namespace, destination) rather than the raw ETW property spellings, so
		// the community rules for that category match the flattened event directly.
		if strings.HasPrefix(evt.GetId(), "wmi_activity:") {
			parts := strings.SplitN(evt.GetId(), ":", 3)
			if len(parts) == 3 {
				return []byte(parts[2])
			}
		}
		// Named-pipe creation finding: "pipe_created:<uuid>:<json>" — the inner JSON is
		// {pipe_name, image_path, pid}. pipe_name aliases to the Sigma PipeName field the
		// Cobalt Strike / C2 pipe_created rules select on.
		if strings.HasPrefix(evt.GetId(), "pipe_created:") {
			parts := strings.SplitN(evt.GetId(), ":", 3)
			if len(parts) == 3 {
				return []byte(parts[2])
			}
		}
		// Event-log-cleared finding: "eventlog_cleared:<uuid>:<json>" — the inner
		// JSON is {channel, user, backup_path}. Surfaces Windows Security/System
		// audit-log clearing (EID 1102 / 104) as T1070.001 (Indicator Removal:
		// Clear Windows Event Logs), a defense-evasion technique with no other
		// detection consumer.
		if strings.HasPrefix(evt.GetId(), "eventlog_cleared:") {
			parts := strings.SplitN(evt.GetId(), ":", 3)
			if len(parts) == 3 {
				return []byte(parts[2])
			}
		}
		// Service-installation finding: "service_installed:<uuid>:<json>" — the
		// inner JSON is {service_name, image_path, service_type, start_type,
		// account}. Surfaces Windows System EID 7045 (a service was installed) as
		// T1543.003 when the service binary looks malicious (PsExec / Cobalt
		// Strike lateral movement and persistence).
		if strings.HasPrefix(evt.GetId(), "service_installed:") {
			parts := strings.SplitN(evt.GetId(), ":", 3)
			if len(parts) == 3 {
				return []byte(parts[2])
			}
		}
		// Removable-device finding: "device_event:<uuid>:<json>" — the inner JSON is
		// {action, device_id, name, vendor_id, product_id, type}. Surfaces USB /
		// removable-media connect events (agent device collector) as T1091 / T1200 /
		// T1052 — a monitored vector for malware replication and USB exfiltration that
		// previously fell through promotion and was silently dropped.
		if strings.HasPrefix(evt.GetId(), "device_event:") {
			parts := strings.SplitN(evt.GetId(), ":", 3)
			if len(parts) == 3 {
				return []byte(parts[2])
			}
		}
		// Agent self-protection finding: "tamper:<uuid>:<json>" — the inner JSON is
		// {tamper_type, component, enforced, path, target_pid, source_pid,
		// source_image, username, signal, access_mask, exit_code, expected_hash,
		// actual_hash, reason}. Surfaces attempts to stop, replace or reconfigure
		// the agent itself (T1562.001 / T1554).
		//
		// This decode is easy to forget and fails quietly when it is: promotion
		// alone gets the event a type and a row, but raw_data falls through to the
		// json.Marshal(evt) below and the payload the rules select on never
		// materialises. The rules then never match, which is indistinguishable from
		// an endpoint nobody has tampered with. Adding a "<type>:<uuid>:<json>"
		// sensor means updating promoteEventType, this decode, the
		// events_event_type_check constraint, and eventTypeCategories — four
		// places, each silent on its own.
		if strings.HasPrefix(evt.GetId(), "tamper:") {
			parts := strings.SplitN(evt.GetId(), ":", 3)
			if len(parts) == 3 {
				return []byte(parts[2])
			}
		}
		raw, _ := json.Marshal(evt)
		return raw
	}

	out, err := json.Marshal(m)
	if err != nil {
		raw, _ := json.Marshal(evt)
		return raw
	}
	return out
}

// addHashes lifts proto FileHashes onto the normalized event under the flat keys
// the IOC matcher (sha256/md5/sha1) and Sigma rules expect. Empty values are
// skipped. Without this, agent-computed hashes never reach the detection layer
// and hash-based IOC matching (known-malware detection) silently never fires.
func addHashes(m map[string]interface{}, h *v1.FileHashes) {
	if h == nil {
		return
	}
	if s := h.GetSha256(); s != "" {
		m["sha256"] = s
	}
	if s := h.GetMd5(); s != "" {
		m["md5"] = s
	}
	if s := h.GetSha1(); s != "" {
		m["sha1"] = s
	}
}

func registryActionString(a v1.RegistryEvent_RegistryAction) string {
	switch a {
	case v1.RegistryEvent_REGISTRY_ACTION_CREATE:
		return "create"
	case v1.RegistryEvent_REGISTRY_ACTION_MODIFY:
		return "modify"
	case v1.RegistryEvent_REGISTRY_ACTION_DELETE:
		return "delete"
	case v1.RegistryEvent_REGISTRY_ACTION_QUERY:
		return "query"
	default:
		return "unknown"
	}
}

func authActionString(a v1.AuthEvent_AuthAction) string {
	switch a {
	case v1.AuthEvent_AUTH_ACTION_LOGIN:
		return "login"
	case v1.AuthEvent_AUTH_ACTION_LOGOUT:
		return "logout"
	case v1.AuthEvent_AUTH_ACTION_PRIVILEGE:
		return "privilege"
	case v1.AuthEvent_AUTH_ACTION_FAILED:
		return "failed"
	case v1.AuthEvent_AUTH_ACTION_SERVICE_TICKET:
		return "kerberos_service_ticket"
	default:
		return "unknown"
	}
}

func processActionString(a v1.ProcessEvent_ProcessAction) string {
	switch a {
	case v1.ProcessEvent_PROCESS_ACTION_CREATE:
		return "create"
	case v1.ProcessEvent_PROCESS_ACTION_TERMINATE:
		return "terminate"
	case v1.ProcessEvent_PROCESS_ACTION_INJECT:
		return "inject"
	case v1.ProcessEvent_PROCESS_ACTION_HOLLOW:
		return "hollow"
	case v1.ProcessEvent_PROCESS_ACTION_UNSPECIFIED:
		return "existing"
	default:
		return "existing"
	}
}

// isolationHeaders returns the response-metadata keys that tell an agent to
// reconcile its isolation state.
//
// **切り出してあるのは、両方向あることを直接確かめるため**です。元は
// gRPC の経路に突き合わせが1つも無く、`FallbackSender` は gRPC を先に
// 試すので、**gRPC が生きている通常時、HTTP 側の巻き戻しは端末に
// 届きませんでした。**
func isolationHeaders(dbStatus, reportedStatus string) []string {
	dbIsolated := dbStatus == "isolated"
	reportedIsolated := reportedStatus == "isolated"
	switch {
	case dbIsolated && !reportedIsolated:
		return []string{"x-edr-should-isolate"}
	case !dbIsolated && reportedIsolated:
		return []string{"x-edr-should-unisolate"}
	}
	return nil
}

// applyCommandAcks closes the audit rows for commands the agent has finished.
//
// command_id は API 側が採番した response_actions.id（#721）。エージェントは
// 受け取った値をそのまま返すので、ここで終了状態に更新できる。
//
// これが無い間、隔離の記録は dispatched のまま残り、期限切れワーカーが
// timeout に畳んでいた。つまり「実際には成功した隔離」も timeout と記録される。
// ack が届いて初めて、成功と「結果が返らなかった」を区別できる。
//
// 終了状態の行は上書きしない。期限切れで畳んだ後に遅れて ack が届いた場合、
// 記録を書き換えると「いつ確定したのか」が失われる。遅れて届いた事実は
// ログに残す。
func (s *Server) applyCommandAcks(ctx context.Context, agentID string, acks []*v1.CommandAck) {
	// 送り箱の行を先に閉じる（記録の行を持たない自動対応の経路でも閉じる）。
	if s.commander != nil {
		for _, ack := range acks {
			s.commander.Acked(ctx, agentID, ack.GetCommandId())
		}
	}
	if len(acks) == 0 || s.pool == nil {
		return
	}
	for _, ack := range acks {
		id := ack.GetCommandId()
		if id == "" {
			continue
		}
		if isForensicsJobID(id) {
			if err := s.applyForensicsAck(ctx, agentID, ack); err != nil {
				slog.Warn("フォレンジックの結果の記録に失敗しました", "agent", agentID, "job", id, "error", err)
			}
			continue
		}
		// response_actions.id は uuid。uuid でない ID を渡すと 22P02 で落ち、
		// 「記録に失敗しました」に紛れる（中継が `nats-<件名>` を ID にしていた
		// 間、手動の操作の ACK は全部この形だった）。照合できない ID として数える。
		if _, perr := uuid.Parse(id); perr != nil {
			noteUnmatchedAck(agentID, id, ackUnmatchedNotRecordID)
			continue
		}
		status := "success"
		if ack.GetStatus() != v1.CommandAck_ACK_STATUS_SUCCESS {
			status = "failure"
		}
		var errMsg *string
		if e := ack.GetError(); e != "" {
			errMsg = &e
		}
		// **送った先の端末からの ACK だけで閉じる**（agent_id も照合する）。
		// ID が記録の行と結び付くようになったので、別の端末が他の行の ID を
		// 名乗って結果を書き換えられないようにする（フォレンジックと同じ作法）。
		tag, err := s.pool.Exec(ctx, `
			UPDATE response_actions
			   SET status_text = $2,
			       error_msg   = COALESCE($3, error_msg)
			 WHERE id = $1
			   AND agent_id = $4::uuid
			   AND status_text IN ('pending', 'dispatched', 'running')
		`, id, status, errMsg, agentID)
		if err != nil {
			slog.Warn("コマンド実行結果の記録に失敗しました",
				"agent", agentID, "command_id", id, "error", err)
			continue
		}
		if tag.RowsAffected() == 0 {
			// **黙らない。** 0 行には 2 つの形があり、意味が違う:
			//   既に確定済み  期限切れで畳まれた後に届いた（続くなら期限が短すぎる）
			//   行が無い      自動対応の経路（行を持たない）か、ID が結び付いていない
			// 後者が手動の操作で続くなら、中継か api が ID を落としている
			// （2026-12-18 の見直し A4 まで、手動の操作は全部ここだった）。
			noteUnmatchedAck(agentID, id, s.classifyUnmatchedAck(ctx, agentID, id))
			continue
		}
		slog.Info("コマンドの実行結果を記録しました",
			"agent", agentID, "command_id", id, "status", status)

		// ロールバックは、**ここで初めて**台帳が「復元済み」になる。
		// 送出した時点ではない（台帳 P4 の「残る穴」）。
		if status == "success" {
			markRollbackReverted(ctx, s.pool, id)
		}
	}
}

// ACK が記録の行に結び付かなかった理由（edr_ingestion_command_acks_unmatched_total の reason）。
const (
	// 行は在るが、既に終了状態（期限切れで畳まれた後に届いた、など）。
	ackUnmatchedAlreadyFinal = "already_final"
	// この端末の行として存在しない（自動対応の経路、または ID が落ちている）。
	ackUnmatchedNoRecord = "no_record"
	// ID が記録の行の形（uuid）ですらない。
	ackUnmatchedNotRecordID = "not_record_id"
	// 0 行の理由を DB に問えなかった。
	ackUnmatchedUnknown = "unknown"
)

// classifyUnmatchedAck は、UPDATE が 0 行だった ACK がなぜ結び付かなかったかを引く。
func (s *Server) classifyUnmatchedAck(ctx context.Context, agentID, id string) string {
	var st string
	err := s.pool.QueryRow(ctx,
		`SELECT status_text FROM response_actions WHERE id = $1 AND agent_id = $2::uuid`,
		id, agentID).Scan(&st)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return ackUnmatchedNoRecord
	case err != nil:
		slog.Warn("結び付かなかった ACK の理由を引けませんでした", "agent", agentID, "command_id", id, "error", err)
		return ackUnmatchedUnknown
	default:
		return ackUnmatchedAlreadyFinal
	}
}

// noteUnmatchedAck は、記録の行を閉じられなかった ACK を数えて残す。
func noteUnmatchedAck(agentID, id, reason string) {
	metrics.IngestionCommandAcksUnmatched.WithLabelValues(reason).Inc()
	slog.Warn("端末の ACK を記録の行に結び付けられませんでした",
		"agent", agentID, "command_id", id, "reason", reason)
}

// isForensicsJobID は、api の /forensics/jobs が採番したジョブの ID か（`fj-<ns>`）。
func isForensicsJobID(id string) bool { return strings.HasPrefix(id, "fj-") }

// applyForensicsAck はフォレンジックのジョブの結果を書きます。
//
// 端末は収集した結果を CommandAck.result で返します。以前の端末は api の
// `/forensics/jobs/:id/result` に認証なしで POST しようとしていて（利用者の
// JWT が要る口なので 401）、結果は一度も保存されていませんでした。
//
// **そのジョブを割り当てられた端末からの ack だけを受けます**（別の端末が
// ジョブの ID を名乗って他社の結果を書き換えられないように）。終わったジョブは
// 書き換えません。
func (s *Server) applyForensicsAck(ctx context.Context, agentID string, ack *v1.CommandAck) error {
	id := ack.GetCommandId()
	var (
		tag pgconn.CommandTag
		err error
	)
	if ack.GetStatus() == v1.CommandAck_ACK_STATUS_SUCCESS {
		tag, err = s.pool.Exec(ctx, `
			UPDATE forensics_jobs
			   SET status = 'done', artifact_data = $3, error_msg = NULL, completed_at = NOW()
			 WHERE id = $1 AND agent_id::text = $2
			   AND status IN ('pending', 'running')`, id, agentID, ack.GetResult())
	} else {
		tag, err = s.pool.Exec(ctx, `
			UPDATE forensics_jobs
			   SET status = 'failed', error_msg = NULLIF($3, ''), completed_at = NOW()
			 WHERE id = $1 AND agent_id::text = $2
			   AND status IN ('pending', 'running')`, id, agentID, ack.GetError())
	}
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		slog.Warn("フォレンジックの結果を受け取りましたが、この端末の未完了のジョブではありません",
			"agent", agentID, "job", id)
		return nil
	}
	slog.Info("フォレンジックの結果を記録しました", "agent", agentID, "job", id,
		"status", ack.GetStatus().String(), "bytes", len(ack.GetResult()))
	return nil
}

// claimForensicsJob は、端末へ送り出す直前のジョブを running にし、送り出した
// 時刻（started_at、期限はここから数える）を残します。そのジョブの端末で、まだ
// pending のときだけ。送ってよければ true を返します。
//
// 書けなかったとき（DB の失敗）は送ります —— 状態が pending のままでも、期限の
// 見回りが畳むので、送らずに指示を失うよりよい。
func (s *Server) claimForensicsJob(ctx context.Context, agentID, jobID string) bool {
	if s.pool == nil {
		return true
	}
	tag, err := s.pool.Exec(ctx,
		`UPDATE forensics_jobs SET status = 'running', started_at = NOW()
		  WHERE id = $1 AND agent_id::text = $2 AND status = 'pending'`,
		jobID, agentID)
	if err == nil {
		return tag.RowsAffected() > 0
	}
	slog.Warn("フォレンジックのジョブを送信済みにできませんでした（送ります）", "agent", agentID, "job", jobID, "error", err)
	return true
}

// unclaimForensicsJob は、running にしたが送れなかったジョブを pending に戻す
// （送り箱へ戻したコマンドを、次の接続でもう一度送れるように）。
// 呼ばれるのはストリームが切れた直後なので、取り消しを外して書く。
func (s *Server) unclaimForensicsJob(ctx context.Context, agentID, jobID string) {
	if s.pool == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), commandQueueDBTimeout)
	defer cancel()
	if _, err := s.pool.Exec(ctx,
		`UPDATE forensics_jobs SET status = 'pending', started_at = NULL
		  WHERE id = $1 AND agent_id::text = $2 AND status = 'running'`,
		jobID, agentID); err != nil {
		slog.Warn("送れなかったフォレンジックのジョブを pending に戻せませんでした（次の接続では送らず、期限切れで失敗になります）",
			"agent", agentID, "job", jobID, "error", err)
	}
}

// renewalProofOf carries the agent's proof of possession (fields 9 and 10 of
// EnrollRequest) to the signer on a renewal. A new enrollment never sends one;
// if a client does, it is dropped here rather than handed to the signer.
func renewalProofOf(req *v1.EnrollRequest, renewal bool) store.RenewalProof {
	if !renewal {
		return store.RenewalProof{}
	}
	return store.RenewalProof{CertPEM: req.GetRenewalCert(), Signature: req.GetRenewalProof()}
}
