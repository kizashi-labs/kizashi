package transport

// B13（技術見直し 2026-12-18）: stream.Send の成功は「サーバが受け取った」ではない。
//
// Send は HTTP/2 の送信窓に収まれば nil を返す。サーバがその通を読む前に
// ストリームが切れると（サーバの再起動・接続断・受信側の詰まり）、通は
// 経路のどこかで消える。以前の agent はその時点で「届いた」として扱い、
// 退避（リングバッファ）にも残さなかった。
//
// この試験は実際の gRPC（127.0.0.1 の TCP）で、**読まずに切るサーバ**を相手に
// 次の 2 つの場面を作り、再接続した先のサーバにその通が届くかを測る。
//
//	1. 生きている送信（SendEvents）で送った直後に切れる
//	2. 退避から吐き出した（drainBuffer）直後に切れる
//
// 再接続には RunWithReconnect の本物の待ち（短命の接続は 5 秒のバックオフ）が
// 入るので、1 本あたり 6〜7 秒かかる。

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	v1 "github.com/edr-platform/proto/agent/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/edr-platform/agent/internal/config"
)

// ackFakeServer は EventStream だけを持つ偽の ingestion。
//
// 1 本目のストリームは cutFirst が true なら**何も読まずに** cut を待って
// エラーで閉じる（読む前に落ちたサーバ）。2 本目以降は受け取った通の
// イベント ID を数える。ack は supportAck のときだけ返す（新しいサーバ）。
// supportAck が false のときは古いサーバと同じく、ヘッダも ack も出さず
// keepalive だけを流す。
type ackFakeServer struct {
	v1.UnimplementedIngestionServiceServer

	cutFirst bool
	dbDown   bool // 受け取った通を保存できず、Unavailable で閉じる（新しいサーバの B13 (3)）
	// noAckFirst: 1 本目のストリームは通を読んで保存するが受領数を返さず、cut で
	// 閉じる（保存した後に受領数が届かなかった —— 送り直しで二重になる場面）。
	noAckFirst bool
	supportAck bool
	cut        chan struct{}

	mu       sync.Mutex
	streams  int
	received map[string]int      // event id → 届いた回数（2 本目以降）
	seqs     map[string][]uint64 // event id → 届いた通の sequence_id（全ストリーム）
	arrived  chan struct{}
}

func newAckFakeServer(cutFirst, supportAck bool) *ackFakeServer {
	return &ackFakeServer{
		cutFirst:   cutFirst,
		supportAck: supportAck,
		cut:        make(chan struct{}),
		received:   map[string]int{},
		seqs:       map[string][]uint64{},
		arrived:    make(chan struct{}, 64),
	}
}

func (s *ackFakeServer) EventStream(stream v1.IngestionService_EventStreamServer) error {
	s.mu.Lock()
	s.streams++
	n := s.streams
	s.mu.Unlock()

	if n == 1 && s.noAckFirst {
		go func() {
			for {
				b, err := stream.Recv()
				if err != nil {
					return
				}
				s.mu.Lock()
				for _, e := range b.GetEvents() {
					s.seqs[e.GetId()] = append(s.seqs[e.GetId()], b.GetSequenceId())
				}
				s.mu.Unlock()
			}
		}()
		if err := stream.SendHeader(metadata.Pairs(batchAckMDKey, "1")); err != nil {
			return err
		}
		select {
		case <-s.cut:
		case <-stream.Context().Done():
		}
		return status.Error(codes.Unavailable, "受領数を返す前に落ちたサーバ")
	}
	if n == 1 && s.cutFirst {
		select {
		case <-s.cut:
		case <-stream.Context().Done():
		}
		return status.Error(codes.Unavailable, "読む前に落ちたサーバ")
	}

	wantAck := false
	if md, ok := metadata.FromIncomingContext(stream.Context()); ok {
		wantAck = len(md.Get(batchAckMDKey)) > 0
	}
	if s.supportAck && wantAck {
		if err := stream.SendHeader(metadata.Pairs(batchAckMDKey, "1")); err != nil {
			return err
		}
	}

	type recvd struct {
		b   *v1.EventBatch
		err error
	}
	ch := make(chan recvd)
	go func() {
		for {
			b, err := stream.Recv()
			ch <- recvd{b, err}
			if err != nil {
				return
			}
		}
	}()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	var count uint64
	for {
		select {
		case r := <-ch:
			if r.err == io.EOF {
				return nil
			}
			if r.err != nil {
				return r.err
			}
			if s.dbDown {
				return status.Error(codes.Unavailable, "イベントを保存できませんでした（試験）")
			}
			count++
			s.mu.Lock()
			for _, e := range r.b.GetEvents() {
				s.received[e.GetId()]++
				s.seqs[e.GetId()] = append(s.seqs[e.GetId()], r.b.GetSequenceId())
			}
			s.mu.Unlock()
			select {
			case s.arrived <- struct{}{}:
			default:
			}
			if s.supportAck && wantAck {
				if err := stream.Send(&v1.ServerCommand{CommandId: "__edr_keepalive__", BatchesReceived: count}); err != nil {
					return err
				}
			}
		case <-tick.C:
			// 古いサーバも 5 秒ごとに keepalive を流す（ここでは試験を速くするため 100ms）。
			if err := stream.Send(&v1.ServerCommand{CommandId: "__edr_keepalive__"}); err != nil {
				return err
			}
		}
	}
}

func (s *ackFakeServer) streamCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.streams
}

func (s *ackFakeServer) count(id string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.received[id]
}

// startAckFake は 127.0.0.1 の空きポートで偽サーバを立て、そこへ繋ぐ agent を
// RunWithReconnect で走らせる。
func startAckFake(t *testing.T, srv *ackFakeServer) (*GRPCClient, *RingBuffer) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gs := grpc.NewServer()
	v1.RegisterIngestionServiceServer(gs, srv)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)

	port := lis.Addr().(*net.TCPAddr).Port
	cfg := &config.Config{}
	cfg.Agent.ID = "00000000-0000-4000-8000-0000000000b1"
	cfg.Server.URL = "http://127.0.0.1"
	cfg.Server.IngestionGRPCPort = port
	cfg.Server.ConnectTimeoutSec = 5

	buf, err := NewRingBuffer(t.TempDir(), 10)
	if err != nil {
		t.Fatal(err)
	}
	c := NewGRPCClient(cfg, buf, nil)
	return c, buf
}

func runClient(t *testing.T, c *GRPCClient) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.RunWithReconnect(ctx); close(done) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	})
}

func waitFor(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%s まで待てませんでした（%s）", what, d)
}

func streamOpen(c *GRPCClient) bool {
	c.streamMu.Lock()
	defer c.streamMu.Unlock()
	return c.stream != nil && c.IsConnected()
}

func oneEventBatch(id string) *v1.EventBatch {
	return &v1.EventBatch{AgentId: "00000000-0000-4000-8000-0000000000b1",
		Events: []*v1.Event{{Id: id, Type: v1.EventType_EVENT_TYPE_PROCESS}}}
}

// 場面 1: 生きている送信が成功を返した直後に、サーバが読まずに落ちる。
func TestLiveSendBeforeCutIsRedelivered(t *testing.T) {
	t.Parallel()
	srv := newAckFakeServer(true, true)
	c, _ := startAckFake(t, srv)
	runClient(t, c)
	waitFor(t, 5*time.Second, "1 本目のストリームが開く", func() bool { return streamOpen(c) })

	if err := c.SendEvents(context.Background(), oneEventBatch("live-1")); err != nil {
		t.Fatalf("SendEvents が失敗しました（この場面では成功を返すのが前提）: %v", err)
	}
	close(srv.cut)

	waitFor(t, 15*time.Second, "再接続して 2 本目のストリームが開く", func() bool { return srv.streamCount() >= 2 })
	waitFor(t, 3*time.Second, "切断前に送った通が再接続先に届く", func() bool { return srv.count("live-1") > 0 })
}

// 場面 2: 退避から吐き出した通が、サーバに読まれる前に切れる。
func TestDrainedBatchBeforeCutIsRedelivered(t *testing.T) {
	t.Parallel()
	srv := newAckFakeServer(true, true)
	c, buf := startAckFake(t, srv)
	if err := c.bufferBatch(oneEventBatch("drain-1")); err != nil {
		t.Fatal(err)
	}
	runClient(t, c)
	// 吐き出しは退避から消す（Ack）まで進む。そこで切る。
	waitFor(t, 5*time.Second, "退避の吐き出しが終わる", func() bool { return streamOpen(c) && buf.Len() == 0 })
	close(srv.cut)

	waitFor(t, 15*time.Second, "再接続して 2 本目のストリームが開く", func() bool { return srv.streamCount() >= 2 })
	waitFor(t, 3*time.Second, "吐き出した通が再接続先に届く", func() bool { return srv.count("drain-1") > 0 })
}

func currentPending(c *GRPCClient) int {
	c.streamMu.Lock()
	s := c.stream
	c.streamMu.Unlock()
	if fl := c.inflightFor(s); fl != nil {
		return fl.pendingLen()
	}
	return -1
}

// 版の組み合わせ: 新しい agent ＋ 新しいサーバ。受領が届いたら手放し、
// 受領待ちが溜まり続けない（重なって届かない）。
func TestAckedBatchesAreReleased(t *testing.T) {
	t.Parallel()
	srv := newAckFakeServer(false, true)
	c, buf := startAckFake(t, srv)
	runClient(t, c)
	waitFor(t, 5*time.Second, "ストリームが開く", func() bool { return streamOpen(c) })
	for _, id := range []string{"a-1", "a-2", "a-3"} {
		if err := c.SendEvents(context.Background(), oneEventBatch(id)); err != nil {
			t.Fatal(err)
		}
	}
	waitFor(t, 3*time.Second, "受領待ちが空になる", func() bool { return currentPending(c) == 0 })
	for _, id := range []string{"a-1", "a-2", "a-3"} {
		if n := srv.count(id); n != 1 {
			t.Fatalf("%s が %d 回届きました（want 1）", id, n)
		}
	}
	if buf.Len() != 0 {
		t.Fatalf("退避に %d 件残っています", buf.Len())
	}
}

// 版の組み合わせ: 新しい agent ＋ 古いサーバ（ヘッダにキーが無く、受領を
// 返さない）。従来どおり Send の成功で手放し、受領待ちは溜まらない。
func TestOldServerFallsBackToSendSuccess(t *testing.T) {
	t.Parallel()
	srv := newAckFakeServer(false, false)
	c, buf := startAckFake(t, srv)
	runClient(t, c)
	waitFor(t, 5*time.Second, "ストリームが開く", func() bool { return streamOpen(c) })
	for _, id := range []string{"o-1", "o-2", "o-3"} {
		if err := c.SendEvents(context.Background(), oneEventBatch(id)); err != nil {
			t.Fatal(err)
		}
	}
	waitFor(t, 3*time.Second, "受領待ちが空になる（古いサーバと分かって手放す）", func() bool { return currentPending(c) == 0 })
	waitFor(t, 3*time.Second, "3 通が届く", func() bool {
		return srv.count("o-1") == 1 && srv.count("o-2") == 1 && srv.count("o-3") == 1
	})
	if buf.Len() != 0 {
		t.Fatalf("退避に %d 件残っています", buf.Len())
	}
}

// B13 (3): サーバが保存できずにストリームを閉じ続けても（DB が止まっている）、
// 送り直しは再接続の待ち（短命の接続は 5 秒から倍々）に縛られて嵐にならず、
// 通は退避に残り続ける（失わない）。
func TestDBDownDoesNotStormAndKeepsTheBatch(t *testing.T) {
	t.Parallel()
	srv := newAckFakeServer(false, true)
	srv.dbDown = true
	c, buf := startAckFake(t, srv)
	if err := c.bufferBatch(oneEventBatch("dbdown-1")); err != nil {
		t.Fatal(err)
	}
	runClient(t, c)
	time.Sleep(13 * time.Second)
	// 0 秒・約 5 秒・約 15 秒（5+10）で繋ぐ。13 秒の窓では 2 本、遅れても 3 本まで。
	if n := srv.streamCount(); n < 2 || n > 3 {
		t.Fatalf("13 秒でストリームを %d 本開きました（want 2〜3。多ければ嵐、1 本なら送り直していない）", n)
	}
	waitFor(t, 3*time.Second, "通が退避に戻っている", func() bool { return buf.Len() >= 1 })
}

func (s *ackFakeServer) seqsOf(id string) []uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]uint64(nil), s.seqs[id]...)
}

// B13 (1): 保存された後に受領数が届かなかった通は送り直すが、**同じ ID に
// 送り直しの印を付けて**送る（退避を通っても ID が変わらない）。サーバはこれで
// 重なりを落とせる。
func TestResentBatchKeepsItsIDWithTheResendMark(t *testing.T) {
	t.Parallel()
	srv := newAckFakeServer(false, true)
	srv.noAckFirst = true
	c, _ := startAckFake(t, srv)
	runClient(t, c)
	waitFor(t, 5*time.Second, "1 本目のストリームが開く", func() bool { return streamOpen(c) })
	if err := c.SendEvents(context.Background(), oneEventBatch("dup-1")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, "1 本目のサーバが通を受け取る", func() bool { return len(srv.seqsOf("dup-1")) == 1 })
	close(srv.cut)
	waitFor(t, 15*time.Second, "送り直しが届く", func() bool { return len(srv.seqsOf("dup-1")) == 2 })

	got := srv.seqsOf("dup-1")
	first, second := got[0], got[1]
	if first&batchIDAssigned == 0 || first&batchIDResend != 0 {
		t.Fatalf("1 回目の通に ID の印が無い／送り直しの印が立っている: %#x", first)
	}
	if second != first|batchIDResend {
		t.Fatalf("送り直した通の sequence_id = %#x、want %#x（同じ ID ＋送り直しの印）", second, first|batchIDResend)
	}
}
