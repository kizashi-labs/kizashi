package ingestion

// B13: EventStream の受領通知（ServerCommand.batches_received）。
//
// agent が `x-edr-batch-ack: 1` を付けて開いたストリームにだけ、
//   - 応答ヘッダに同じキーを載せる（agent はこれで「返すサーバ」と知る）
//   - 処理し終えた通の累計数を返す
// 付けない agent（古い版）には、ヘッダのキーも累計数も出さない。

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/edr-platform/proto/agent/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func serveBatchAck(t *testing.T) v1.IngestionServiceClient {
	t.Helper()
	return serveBatchAckWith(t, &Server{store: covStubStore{}, commander: covStubDispatcher{}, shutdown: make(chan struct{})})
}

func serveBatchAckWith(t *testing.T, s *Server) v1.IngestionServiceClient {
	t.Helper()
	gs := grpc.NewServer()
	v1.RegisterIngestionServiceServer(gs, s)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = gs.Serve(ln) }()
	t.Cleanup(gs.Stop)
	conn, err := grpc.NewClient(ln.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return v1.NewIngestionServiceClient(conn)
}

const batchAckTestAgent = "00000000-0000-4000-8000-0000000000b1"

func TestEventStreamReturnsBatchesReceivedWhenAsked(t *testing.T) {
	c := serveBatchAck(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ctx = metadata.AppendToOutgoingContext(ctx, "x-agent-id", batchAckTestAgent, batchAckMDKey, "1")
	stream, err := c.EventStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// ヘッダはストリームを開いた直後に出る（最初の keepalive の 5 秒を待たない）。
	hdrCh := make(chan metadata.MD, 1)
	go func() { md, _ := stream.Header(); hdrCh <- md }()
	select {
	case md := <-hdrCh:
		if v := md.Get(batchAckMDKey); len(v) == 0 || v[0] != "1" {
			t.Fatalf("応答ヘッダに %s=1 がありません: %v", batchAckMDKey, md)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("受領通知を求めたのに、応答ヘッダが 2 秒以内に来ませんでした")
	}

	for i := 0; i < 3; i++ {
		if err := stream.Send(&v1.EventBatch{AgentId: batchAckTestAgent}); err != nil {
			t.Fatal(err)
		}
	}
	var got uint64
	for got < 3 {
		cmd, err := stream.Recv()
		if err != nil {
			t.Fatalf("累計数 3 を受け取る前に終わりました（最後に見た数 %d）: %v", got, err)
		}
		if cmd.GetCommand() != nil {
			t.Fatalf("受領通知が command を持っています: %v", cmd)
		}
		if n := cmd.GetBatchesReceived(); n < got {
			t.Fatalf("累計数が減りました: %d → %d", got, n)
		} else {
			got = n
		}
	}
	if got != 3 {
		t.Fatalf("累計数 = %d、want 3", got)
	}
}

// 古い agent（メタデータ無し）には何も変えない。
func TestEventStreamOmitsBatchAckForOldAgents(t *testing.T) {
	c := serveBatchAck(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ctx = metadata.AppendToOutgoingContext(ctx, "x-agent-id", batchAckTestAgent)
	stream, err := c.EventStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&v1.EventBatch{AgentId: batchAckTestAgent}); err != nil {
		t.Fatal(err)
	}
	// 最初に届くのは 5 秒ごとの keepalive。受領通知は出さない。
	cmd, err := stream.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if n := cmd.GetBatchesReceived(); n != 0 {
		t.Fatalf("求めていない agent に累計数 %d が出ました", n)
	}
	md, err := stream.Header()
	if err != nil {
		t.Fatal(err)
	}
	if v := md.Get(batchAckMDKey); len(v) != 0 {
		t.Fatalf("求めていない agent の応答ヘッダに %s があります: %v", batchAckMDKey, v)
	}
}

// (3) 保存に失敗した通は数えない。累計数なので途中の 1 通だけ抜かせない ——
// 失敗したらそれ以降を数えずにストリームをエラーで閉じ、agent が受領待ちを
// 退避へ戻して送り直す。
func TestEventStreamDoesNotCountABatchThatFailedToPersist(t *testing.T) {
	s := &Server{store: covStubStore{}, commander: covStubDispatcher{}, shutdown: make(chan struct{})}
	var calls atomic.Int32
	s.persistEvents = func(context.Context, string, []preppedEvent) error {
		if calls.Add(1) == 2 {
			return errors.New("DB に届きません（試験）")
		}
		return nil
	}
	c := serveBatchAckWith(t, s)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ctx = metadata.AppendToOutgoingContext(ctx, "x-agent-id", batchAckTestAgent, batchAckMDKey, "1")
	stream, err := c.EventStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ev := []*v1.Event{{Id: "e", Type: v1.EventType_EVENT_TYPE_PROCESS}}
	for i := 0; i < 3; i++ {
		if err := stream.Send(&v1.EventBatch{AgentId: batchAckTestAgent, Events: ev}); err != nil {
			break // サーバが閉じた後の Send は失敗してよい
		}
	}
	var maxSeen uint64
	for {
		cmd, err := stream.Recv()
		if err != nil {
			if st, _ := status.FromError(err); st.Code() != codes.Unavailable {
				t.Fatalf("保存に失敗したストリームは Unavailable で閉じるはず: %v（最後に見た数 %d）", err, maxSeen)
			}
			break
		}
		if n := cmd.GetBatchesReceived(); n > maxSeen {
			maxSeen = n
		}
	}
	if maxSeen > 1 {
		t.Fatalf("保存に失敗した 2 通目以降まで数えました（累計 %d）。agent はその通を手放します", maxSeen)
	}
}

// Codex の指摘（#2548）: 受領通知を求めない古い agent は送り直さないので、DB の
// 一時的な失敗で書けなかった分はそこで失われる。欠落数
// （edr_ingestion_event_insert_failures_total。警報 EDRIngestionEventWritesFailing が
// 読む）に数え、NATS へは流す。送り直す新しい agent の分は数えない。
func TestOldAgentPersistFailureIsCountedAsLost(t *testing.T) {
	s := &Server{store: covStubStore{}, commander: covStubDispatcher{}, shutdown: make(chan struct{})}
	s.persistEvents = func(context.Context, string, []preppedEvent) error {
		return errors.New("DB に届きません（試験）")
	}
	batch := &v1.EventBatch{AgentId: batchAckTestAgent, Events: []*v1.Event{
		{Id: "a", Type: v1.EventType_EVENT_TYPE_PROCESS},
		{Id: "b", Type: v1.EventType_EVENT_TYPE_PROCESS},
	}}

	before := lostCounter(t)
	if err := s.publishEventBatch(context.Background(), batchAckTestAgent, batch, false); err != nil {
		t.Fatalf("古い agent の分はエラーを返さない（ストリームを閉じても送り直さない）: %v", err)
	}
	if got := lostCounter(t) - before; got != 2 {
		t.Fatalf("欠落数の増え = %v、want 2", got)
	}

	before = lostCounter(t)
	if err := s.publishEventBatch(context.Background(), batchAckTestAgent, batch, true); err == nil {
		t.Fatal("新しい agent の分はエラーを返すはず（送り直させる）")
	}
	if got := lostCounter(t) - before; got != 0 {
		t.Fatalf("送り直す分を欠落に数えた: %v", got)
	}
}
