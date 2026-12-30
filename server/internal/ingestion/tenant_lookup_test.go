package ingestion

// B16（2026-12-18 の見直し）: 端末のテナントを DB に聞けなかったことを
// 「テナントが無い」と取り違えない。
//
// 以前の resolveTenant は、問い合わせの失敗（接続断・時間切れなど）でも ""
// を返して 5 分キャッシュした。"" は「tenant_id 列を書かず DEFAULT（既定
// テナント）に落とす」なので、DB の一時的な失敗 1 回で、その端末の
// イベントが 5 分間すべて既定テナントへ書かれた（マルチテナントでの取り違え）。

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/edr-platform/proto/agent/v1"
	"github.com/edr-platform/server/internal/metrics"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	dto "github.com/prometheus/client_model/go"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const tenantTestAgent = "00000000-0000-4000-8000-0000000000c6"
const tenantTestTenant = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

func tenantLookupFailures(t *testing.T, reason string) float64 {
	t.Helper()
	// 数える reason は起動時に 0 で作る一覧に載っていること（警報が最初の
	// 1 回を見られるように。metrics.IngestionTenantLookupFailureReasons）。
	listed := false
	for _, r := range metrics.IngestionTenantLookupFailureReasons {
		listed = listed || r == reason
	}
	if !listed {
		t.Fatalf("reason=%q が IngestionTenantLookupFailureReasons にありません", reason)
	}
	var m dto.Metric
	if err := metrics.IngestionTenantLookupFailures.WithLabelValues(reason).Write(&m); err != nil {
		t.Fatalf("カウンタを読めない: %v", err)
	}
	return m.GetCounter().GetValue()
}

// insertRecorder は insertForTenant の差し込み。書いたテナントを順に控える。
type insertRecorder struct {
	mu      sync.Mutex
	tenants []string
}

func (r *insertRecorder) insert(_ context.Context, _ string, tenantID string, _ []preppedEvent) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tenants = append(r.tenants, tenantID)
	return nil
}

func (r *insertRecorder) written() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.tenants...)
}

func tenantTestBatch() *v1.EventBatch {
	return &v1.EventBatch{AgentId: tenantTestAgent, Events: []*v1.Event{
		{Id: "a", Type: v1.EventType_EVENT_TYPE_PROCESS},
		{Id: "b", Type: v1.EventType_EVENT_TYPE_PROCESS},
	}}
}

func newTenantTestServer(rec *insertRecorder, lookup func(context.Context, string) (*string, error)) *Server {
	return &Server{
		store:           covStubStore{},
		commander:       covStubDispatcher{},
		shutdown:        make(chan struct{}),
		tenantLookup:    lookup,
		insertForTenant: rec.insert,
	}
}

// 一時エラーはキャッシュしない・既定テナントへ書かない・次の通で引き直して
// 正しいテナントへ書く。失敗の理由ごとに分けて測る（PostgreSQL の答えた
// 接続の失敗・資源不足・停止と、答えの無い時間切れ）。
func TestTransientTenantLookupFailureIsNotCachedNorWrittenToTheDefaultTenant(t *testing.T) {
	transient := map[string]error{
		"接続断 08006":  &pgconn.PgError{Code: "08006"},
		"資源不足 53300": &pgconn.PgError{Code: "53300"},
		"停止中 57P01":  &pgconn.PgError{Code: "57P01"},
		"時間切れ（答え無し）": context.DeadlineExceeded,
	}
	for name, failure := range transient {
		t.Run(name, func(t *testing.T) {
			rec := &insertRecorder{}
			var calls atomic.Int32
			tenant := tenantTestTenant
			s := newTenantTestServer(rec, func(context.Context, string) (*string, error) {
				if calls.Add(1) == 1 {
					return nil, failure
				}
				return &tenant, nil
			})

			before := tenantLookupFailures(t, "db_unavailable")
			err := s.publishEventBatch(context.Background(), tenantTestAgent, tenantTestBatch(), true)
			if err == nil {
				t.Fatal("テナントを引けなかった通をエラーにせず受けました（送り直されません）")
			}
			var tle *tenantLookupError
			if !errors.As(err, &tle) {
				t.Fatalf("テナントの引き損ねとして返っていません: %v", err)
			}
			if w := rec.written(); len(w) != 0 {
				t.Fatalf("テナントを引けなかったのに書きました（テナント %q。\"\" は既定テナント）", w)
			}
			if got := tenantLookupFailures(t, "db_unavailable") - before; got != 1 {
				t.Fatalf("db_unavailable の増え = %v、want 1", got)
			}

			// 送り直し: キャッシュされていなければ引き直して正しいテナントへ書く。
			if err := s.publishEventBatch(context.Background(), tenantTestAgent, tenantTestBatch(), true); err != nil {
				t.Fatalf("送り直しが失敗しました: %v", err)
			}
			if w := rec.written(); len(w) != 1 || w[0] != tenantTestTenant {
				t.Fatalf("送り直しで書いたテナント = %q、want [%s]（引けなかったことがキャッシュされています）", w, tenantTestTenant)
			}
			if calls.Load() != 2 {
				t.Fatalf("問い合わせ回数 = %d、want 2", calls.Load())
			}

			// 引けたテナントはキャッシュする（500 ms ごとに撃たない）。
			if err := s.publishEventBatch(context.Background(), tenantTestAgent, tenantTestBatch(), true); err != nil {
				t.Fatal(err)
			}
			if calls.Load() != 2 {
				t.Fatalf("引けたテナントをキャッシュしていません（問い合わせ %d 回）", calls.Load())
			}
		})
	}
}

// 一時的でない失敗（権限など）も「テナントが無い」ではない。既定テナントへ
// 書かず、キャッシュもしない。
func TestNonTransientTenantLookupFailureIsNotTreatedAsNoTenant(t *testing.T) {
	rec := &insertRecorder{}
	var calls atomic.Int32
	s := newTenantTestServer(rec, func(context.Context, string) (*string, error) {
		calls.Add(1)
		return nil, &pgconn.PgError{Code: "42501"}
	})
	before := tenantLookupFailures(t, "db_error")
	for i := 0; i < 2; i++ {
		if err := s.publishEventBatch(context.Background(), tenantTestAgent, tenantTestBatch(), true); err == nil {
			t.Fatal("テナントを引けなかった通をエラーにせず受けました")
		}
	}
	if w := rec.written(); len(w) != 0 {
		t.Fatalf("テナントを引けなかったのに書きました: %q", w)
	}
	if calls.Load() != 2 {
		t.Fatalf("引けなかったことをキャッシュしています（問い合わせ %d 回、want 2）", calls.Load())
	}
	if got := tenantLookupFailures(t, "db_error") - before; got != 2 {
		t.Fatalf("db_error の増え = %v、want 2", got)
	}
}

// 受領通知を求めない古い agent は送り直さない。それでも既定テナントへは
// 書かない —— 失った件数として数える（取り違えるより、失ったと分かる方を
// 選ぶ）。
func TestOldAgentTenantLookupFailureIsCountedAsLostNotWrittenToDefault(t *testing.T) {
	rec := &insertRecorder{}
	s := newTenantTestServer(rec, func(context.Context, string) (*string, error) {
		return nil, &pgconn.PgError{Code: "08006"}
	})
	before := lostCounter(t)
	if err := s.publishEventBatch(context.Background(), tenantTestAgent, tenantTestBatch(), false); err != nil {
		t.Fatalf("古い agent の分はエラーを返さない: %v", err)
	}
	if w := rec.written(); len(w) != 0 {
		t.Fatalf("テナントを引けなかったのに書きました: %q", w)
	}
	if got := lostCounter(t) - before; got != 2 {
		t.Fatalf("欠落数の増え = %v、want 2", got)
	}
}

// 「本当にテナントが無い」（agents 行が無い・行にテナントが無い）は従来どおり
// 既定テナントへ書き、キャッシュする。読み出し側のビュー（migration 469）も
// テナントの無い行を既定テナントとして読むので、ここは取り違えではない。
// ただし黙らない（計器に数える）。
func TestAgentWithoutTenantGoesToTheDefaultTenantAndIsCounted(t *testing.T) {
	cases := map[string]struct {
		lookup func(context.Context, string) (*string, error)
		reason string
	}{
		"agents 行が無い":   {func(context.Context, string) (*string, error) { return nil, pgx.ErrNoRows }, "no_agent_row"},
		"テナントが NULL の行": {func(context.Context, string) (*string, error) { return nil, nil }, "no_tenant"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			rec := &insertRecorder{}
			var calls atomic.Int32
			s := newTenantTestServer(rec, func(ctx context.Context, id string) (*string, error) {
				calls.Add(1)
				return c.lookup(ctx, id)
			})
			before := tenantLookupFailures(t, c.reason)
			for i := 0; i < 2; i++ {
				if err := s.publishEventBatch(context.Background(), tenantTestAgent, tenantTestBatch(), true); err != nil {
					t.Fatal(err)
				}
			}
			if w := rec.written(); len(w) != 2 || w[0] != "" || w[1] != "" {
				t.Fatalf("書いたテナント = %q、want 既定（\"\"）を 2 回", w)
			}
			if calls.Load() != 1 {
				t.Fatalf("テナントが無いことをキャッシュしていません（問い合わせ %d 回）", calls.Load())
			}
			if got := tenantLookupFailures(t, c.reason) - before; got != 1 {
				t.Fatalf("%s の増え = %v、want 1", c.reason, got)
			}
		})
	}
}

// 端から端まで: 送り直す agent のストリームで、テナントを引けなかった通は
// Unavailable で閉じられ（数えられない）、送り直した通は正しいテナントへ入る。
func TestEventStreamResendAfterTenantLookupFailureLandsInTheRightTenant(t *testing.T) {
	rec := &insertRecorder{}
	var calls atomic.Int32
	tenant := tenantTestTenant
	s := newTenantTestServer(rec, func(context.Context, string) (*string, error) {
		if calls.Add(1) == 1 {
			return nil, &pgconn.PgError{Code: "08006"}
		}
		return &tenant, nil
	})
	c := serveBatchAckWith(t, s)

	send := func() (uint64, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		ctx = metadata.AppendToOutgoingContext(ctx, "x-agent-id", tenantTestAgent, batchAckMDKey, "1")
		stream, err := c.EventStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := stream.Send(tenantTestBatch()); err != nil {
			t.Fatal(err)
		}
		for {
			cmd, err := stream.Recv()
			if err != nil {
				return 0, err
			}
			if n := cmd.GetBatchesReceived(); n > 0 {
				_ = stream.CloseSend()
				return n, nil
			}
		}
	}

	if n, err := send(); err == nil {
		t.Fatalf("テナントを引けなかった通を受領しました（累計 %d）。agent はその通を手放します", n)
	} else if st, _ := status.FromError(err); st.Code() != codes.Unavailable {
		t.Fatalf("Unavailable で閉じるはず（agent が送り直す）: %v", err)
	}
	if w := rec.written(); len(w) != 0 {
		t.Fatalf("テナントを引けなかった通を書きました: %q", w)
	}

	if n, err := send(); err != nil || n != 1 {
		t.Fatalf("送り直しが受領されません: n=%d err=%v", n, err)
	}
	if w := rec.written(); len(w) != 1 || w[0] != tenantTestTenant {
		t.Fatalf("送り直しで書いたテナント = %q、want [%s]", w, tenantTestTenant)
	}
}
