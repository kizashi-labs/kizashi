package ingestion

// B13 (1): 送り直された通の重なりを落とす（batch_dedup.go）。

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	v1 "github.com/edr-platform/proto/agent/v1"
	"github.com/edr-platform/server/internal/metrics"
	"github.com/jackc/pgx/v5/pgxpool"
	dto "github.com/prometheus/client_model/go"
	"google.golang.org/grpc/metadata"

	"github.com/google/uuid"
)

// sendAndWaitAck は 1 本のストリームで通を送り、累計数が want に届くまで待つ。
// ストリームは閉じずに残す（試験の終わりに切る）—— 端末から見て切れたが、
// サーバ側ではまだ終わっていない（半開き）ストリームの形。メモリの照合リングは
// その agent のストリームがある間だけ持ち、終わった後は DB で照合する。
func sendAndWaitAck(t *testing.T, c v1.IngestionServiceClient, agentID string, seqs []uint64, want uint64) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	ctx = metadata.AppendToOutgoingContext(ctx, "x-agent-id", agentID, batchAckMDKey, "1")
	stream, err := c.EventStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ev := []*v1.Event{{Id: "e", Type: v1.EventType_EVENT_TYPE_PROCESS}}
	for _, seq := range seqs {
		if err := stream.Send(&v1.EventBatch{AgentId: agentID, SequenceId: seq, Events: ev}); err != nil {
			t.Fatal(err)
		}
	}
	for {
		cmd, err := stream.Recv()
		if err != nil {
			t.Fatalf("累計数 %d を受け取る前に終わりました: %v", want, err)
		}
		if cmd.GetBatchesReceived() >= want {
			break
		}
	}
}

func TestResentBatchAlreadyStoredIsCountedButNotStoredAgain(t *testing.T) {
	s := &Server{store: covStubStore{}, commander: covStubDispatcher{}, shutdown: make(chan struct{})}
	var stored atomic.Int32
	s.persistEvents = func(context.Context, string, []preppedEvent) error {
		stored.Add(1)
		return nil
	}
	c := serveBatchAckWith(t, s)
	agent := batchAckTestAgent

	const x, y = uint64(0x1234), uint64(0x5678)
	// 1 本目: ID x の通を保存する。受領数が agent に届かなかったとする
	// （サーバ側ではストリームがまだ終わっていない）。
	sendAndWaitAck(t, c, agent, []uint64{batchIDAssigned | x}, 1)
	if got := stored.Load(); got != 1 {
		t.Fatalf("1 本目で保存した通 = %d、want 1", got)
	}
	// 2 本目: agent が x を送り直しの印つきで送る。保存せずに数える。
	// 印つきでも初めての ID y は保存する。
	sendAndWaitAck(t, c, agent, []uint64{batchIDAssigned | batchIDResend | x, batchIDAssigned | batchIDResend | y}, 2)
	if got := stored.Load(); got != 2 {
		t.Fatalf("保存した通 = %d、want 2（x は保存済みなので数えるだけ、y は保存）", got)
	}
	// 古い agent の番号（印なし）は照合しない —— 同じ値でも別の通。
	sendAndWaitAck(t, c, agent, []uint64{7, 7}, 2)
	if got := stored.Load(); got != 4 {
		t.Fatalf("保存した通 = %d、want 4（印の無い番号で捨ててはいけない）", got)
	}
}

// sequence_id の印の読み方。最上位ビットが無い番号（古い agent）は ID として扱わない。
func TestSplitBatchID(t *testing.T) {
	for _, c := range []struct {
		seq              uint64
		id               int64
		eligible, resend bool
	}{
		{0, 0, false, false},
		{7, 0, false, false},
		{batchIDAssigned | 5, 5, true, false},
		{batchIDAssigned | batchIDResend | 5, 5, true, true},
		{batchIDResend | 5, 0, false, false}, // 印の片方だけは古い番号として扱う
	} {
		id, el, re := splitBatchID(c.seq)
		if id != c.id || el != c.eligible || re != c.resend {
			t.Errorf("splitBatchID(%#x) = (%d,%v,%v), want (%d,%v,%v)", c.seq, id, el, re, c.id, c.eligible, c.resend)
		}
	}
}

func TestBatchIDRingForgetsTheOldest(t *testing.T) {
	r := &batchIDRing{}
	for i := 0; i < recentBatchIDs+10; i++ {
		r.add(int64(i))
	}
	if r.has(0) || r.has(9) {
		t.Fatal("上限を超えても古い ID を覚えています（メモリが際限なく伸びる）")
	}
	if !r.has(10) || !r.has(int64(recentBatchIDs+9)) {
		t.Fatal("直近の ID を忘れています")
	}
}

// ingestion の再起動・別の台への再接続: メモリには無いので DB で照合する。
func TestResentBatchIsFoundInTheDBAfterRestart(t *testing.T) {
	pool := vocabPool(t)
	ctx := context.Background()
	agent := uuid.NewString()
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM ingest_batch_ids WHERE agent_id = $1::uuid`, agent) })

	before := &Server{pool: pool}
	tail := &streamBatchIDs{}
	tail.add(42)
	before.rememberStreamBatches(ctx, agent, tail)

	after := &Server{pool: pool} // 再起動後（メモリは空）
	if ok, err := after.batchAlreadyStored(ctx, nil, agent, 42); err != nil || !ok {
		t.Fatal("ストリームの終わりに書いた ID を、再起動後のサーバが見つけられません")
	}
	if ok, err := after.batchAlreadyStored(ctx, nil, agent, 43); err != nil || ok {
		t.Fatal("書いていない ID を保存済みと答えました（その通を失います）")
	}

	// 期限を過ぎた行は同じ端末の分を書くときに消える。
	if _, err := pool.Exec(ctx, `INSERT INTO ingest_batch_ids (agent_id, batch_id, keep_until) VALUES ($1::uuid, 1, now() - interval '1 second')`, agent); err != nil {
		t.Fatal(err)
	}
	after.rememberStreamBatches(ctx, agent, tail)
	keepOf := func(id int64) (time.Duration, bool) {
		var left float64
		err := pool.QueryRow(ctx, `SELECT EXTRACT(EPOCH FROM keep_until - now()) FROM ingest_batch_ids WHERE agent_id = $1::uuid AND batch_id = $2`, agent, id).Scan(&left)
		if err != nil {
			return 0, false
		}
		return time.Duration(left * float64(time.Second)), true
	}
	if _, ok := keepOf(1); ok {
		t.Fatal("期限を過ぎた行が消えていません（表が伸び続けます）")
	}

	// 途中で書き足した分は 1 時間だけ残し、末尾として書き直した分は 7 日に延びる
	// （Codex の指摘: 途中の分まで 7 日残すと 1 台で 1 日約 17 万行積もる）。
	after.insertBatchIDs(ctx, agent, []int64{77}, midStreamIDKeep)
	if left, ok := keepOf(77); !ok || left > 2*time.Hour {
		t.Fatalf("途中で書き足した行の残り = %v（ok=%v）、want 約 1 時間", left, ok)
	}
	end := &streamBatchIDs{}
	end.add(77)
	after.rememberStreamBatches(ctx, agent, end)
	if left, ok := keepOf(77); !ok || left < 6*24*time.Hour {
		t.Fatalf("末尾として書き直した行の残り = %v、want 約 7 日", left)
	}
	// 同じ ID が 1 回に 2 度入っても書ける（Codex の指摘: ON CONFLICT DO UPDATE は
	// 同じ文の中で同じ行を 2 度更新できず、21000 で文ごと落ちる。一緒の ID も
	// 書かれない）。journal から移した後、外す前に落ちると同じ通が 2 度来る。
	if !after.insertBatchIDs(ctx, agent, []int64{88, 89, 88}, midStreamIDKeep) {
		t.Fatal("同じ ID を 2 度含む書き込みが失敗しました")
	}
	if _, ok := keepOf(89); !ok {
		t.Fatal("一緒に渡した ID が書かれていません")
	}
	// 途中の書き足しが後から来ても短くしない。
	after.insertBatchIDs(ctx, agent, []int64{77}, midStreamIDKeep)
	if left, _ := keepOf(77); left < 6*24*time.Hour {
		t.Fatalf("途中の書き足しで末尾の行の期限が縮みました: %v", left)
	}
}

// Codex の指摘（#2548）: 停止（SIGTERM）のとき、EventStream は受信の goroutine を
// 待たずに返していた。GracefulStop は handler しか待たないので、処理中の通の
// ID をストリームの末尾として DB に書く前にプロセスが終わり得る —— 再起動後の
// 照合が効かず、送り直しが二重に入る。handler が返った時点で書いていること。
//
// gRPC を介さずに handler を直接呼ぶ。受信は handler が返った後も詰まったままに
// しておくので、受信の goroutine の終わりで書く形（直す前）では、返った時点で
// 何も書かれていない。
func TestShutdownFlushesTheStreamTailBeforeTheHandlerReturns(t *testing.T) {
	s := &Server{store: covStubStore{}, commander: covStubDispatcher{}, shutdown: make(chan struct{})}
	entered := make(chan struct{})
	release := make(chan struct{})
	s.persistEvents = func(context.Context, string, []preppedEvent) error {
		close(entered)
		<-release // 停止の瞬間に保存の途中だった通
		return nil
	}
	var mu sync.Mutex
	var sunk []int64
	s.batchIDSink = func(_ string, ids []int64) {
		mu.Lock()
		sunk = append(sunk, ids...)
		mu.Unlock()
	}
	fs := newFakeEventStream(batchAckTestAgent)
	defer fs.cancel()
	fs.recv <- &v1.EventBatch{AgentId: batchAckTestAgent, SequenceId: batchIDAssigned | 99,
		Events: []*v1.Event{{Id: "e", Type: v1.EventType_EVENT_TYPE_PROCESS}}}

	returned := make(chan struct{})
	go func() {
		_ = s.EventStream(fs)
		// handler が返った瞬間に測る（受信の goroutine はまだ Recv で詰まっている）。
		mu.Lock()
		defer mu.Unlock()
		if len(sunk) != 1 || sunk[0] != 99 {
			t.Errorf("handler が返った時点で末尾の ID が書かれていません: %v", sunk)
		}
		close(returned)
	}()
	<-entered
	close(s.shutdown)
	go func() { time.Sleep(200 * time.Millisecond); close(release) }()
	select {
	case <-returned:
	case <-time.After(15 * time.Second):
		t.Fatal("停止しても handler が返りません")
	}
}

// fakeEventStream は EventStream の handler を直接呼ぶためのストリーム。
// Recv は recv に入れた通を返し、空なら ctx が切れるまで詰まる。
type fakeEventStream struct {
	v1.IngestionService_EventStreamServer
	ctx    context.Context
	cancel context.CancelFunc
	recv   chan *v1.EventBatch
	acked  atomic.Uint64 // Send で返した受領数の最大
}

func newFakeEventStream(agentID string) *fakeEventStream {
	ctx, cancel := context.WithCancel(metadata.NewIncomingContext(context.Background(),
		metadata.Pairs("x-agent-id", agentID, batchAckMDKey, "1")))
	return &fakeEventStream{ctx: ctx, cancel: cancel, recv: make(chan *v1.EventBatch, 8)}
}

func (f *fakeEventStream) Context() context.Context     { return f.ctx }
func (f *fakeEventStream) SendHeader(metadata.MD) error { return nil }
func (f *fakeEventStream) Send(c *v1.ServerCommand) error {
	if n := c.GetBatchesReceived(); n > f.acked.Load() {
		f.acked.Store(n)
	}
	return nil
}
func (f *fakeEventStream) Recv() (*v1.EventBatch, error) {
	select {
	case b := <-f.recv:
		return b, nil
	case <-f.ctx.Done():
		return nil, f.ctx.Err()
	}
}

// Codex の指摘（#2548）: 古いストリームの保存が切断の後も続いている間に、端末が
// 繋ぎ直して同じ通を送り直す。照合が記録より先に走ると、両方が保存する。
// 同じ agent の照合・保存・記録はストリーム間で直列にすること。
func TestOverlappingStreamsDoNotStoreTheSameBatchTwice(t *testing.T) {
	s := &Server{store: covStubStore{}, commander: covStubDispatcher{}, shutdown: make(chan struct{})}
	var calls atomic.Int32
	entered := make(chan struct{})
	release := make(chan struct{})
	s.persistEvents = func(context.Context, string, []preppedEvent) error {
		if calls.Add(1) == 1 {
			close(entered)
			<-release // 古いストリームの保存が長引いている
		}
		return nil
	}
	ev := []*v1.Event{{Id: "e", Type: v1.EventType_EVENT_TYPE_PROCESS}}

	old := newFakeEventStream(batchAckTestAgent)
	defer old.cancel()
	old.recv <- &v1.EventBatch{AgentId: batchAckTestAgent, SequenceId: batchIDAssigned | 42, Events: ev}
	go func() { _ = s.EventStream(old) }()
	<-entered
	old.cancel() // 切れた（保存は切り離した ctx で続く）

	before := duplicateCounter(t)
	fresh := newFakeEventStream(batchAckTestAgent)
	defer fresh.cancel()
	fresh.recv <- &v1.EventBatch{AgentId: batchAckTestAgent, SequenceId: batchIDAssigned | batchIDResend | 42, Events: ev}
	go func() { _ = s.EventStream(fresh) }()

	time.Sleep(200 * time.Millisecond)
	close(release)
	deadline := time.Now().Add(5 * time.Second)
	for duplicateCounter(t)-before < 1 && calls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("保存の回数 = %d、want 1（送り直しは保存済みとして数えるだけ）", got)
	}
	if got := duplicateCounter(t) - before; got != 1 {
		t.Fatalf("重複として数えた回数 = %v、want 1", got)
	}
}

func duplicateCounter(t *testing.T) float64 {
	t.Helper()
	var m dto.Metric
	if err := metrics.IngestionDuplicateBatches.Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetCounter().GetValue()
}

// Codex の指摘（#2548）: agent ごとの照合リングに外す経路が無く、一度繋いだ端末の
// 分がプロセスが終わるまで残っていた。その agent のストリームが無くなったら、
// 末尾を DB に書いてから外すこと。
func TestBatchRingIsReleasedWhenTheLastStreamEnds(t *testing.T) {
	s := &Server{store: covStubStore{}, commander: covStubDispatcher{}, shutdown: make(chan struct{})}
	processed := make(chan struct{}, 4)
	s.persistEvents = func(context.Context, string, []preppedEvent) error {
		processed <- struct{}{}
		return nil
	}
	var mu sync.Mutex
	var sunk []int64
	s.batchIDSink = func(_ string, ids []int64) {
		mu.Lock()
		sunk = append(sunk, ids...)
		mu.Unlock()
	}
	ev := []*v1.Event{{Id: "e", Type: v1.EventType_EVENT_TYPE_PROCESS}}

	fs := newFakeEventStream(batchAckTestAgent)
	fs.recv <- &v1.EventBatch{AgentId: batchAckTestAgent, SequenceId: batchIDAssigned | 7, Events: ev}
	go func() { _ = s.EventStream(fs) }()
	<-processed
	if n := s.batchRingCount(); n != 1 {
		t.Fatalf("ストリームがある間のリング = %d、want 1", n)
	}
	fs.cancel()

	deadline := time.Now().Add(5 * time.Second)
	for s.batchRingCount() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := s.batchRingCount(); n != 0 {
		t.Fatalf("ストリームが終わった後もリングが残っています: %d", n)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(sunk) != 1 || sunk[0] != 7 {
		t.Fatalf("外す前に末尾を書いていない: %v", sunk)
	}
}

// Codex の指摘（#2548）: ingestion を複数台にした構成で、端末が別の台へ繋ぎ
// 直したとき、古い側のストリームはしばらく終わらない（半開き）。ID を終わりに
// しか書かないと、その間の送り直しは別の台から見えず二重に入る。ストリームの
// 途中でも、新しい通が来なくても、数秒ごとに書き足すこと。
func TestBatchIDsReachTheDBWhileTheStreamIsStillOpen(t *testing.T) {
	s := &Server{store: covStubStore{}, commander: covStubDispatcher{}, shutdown: make(chan struct{})}
	s.batchIDFlushEvery = 50 * time.Millisecond
	s.persistEvents = func(context.Context, string, []preppedEvent) error { return nil }
	var mu sync.Mutex
	var sunk []int64
	s.batchIDSink = func(_ string, ids []int64) {
		mu.Lock()
		sunk = append(sunk, ids...)
		mu.Unlock()
	}
	fs := newFakeEventStream(batchAckTestAgent)
	defer fs.cancel()
	ev := []*v1.Event{{Id: "e", Type: v1.EventType_EVENT_TYPE_PROCESS}}
	fs.recv <- &v1.EventBatch{AgentId: batchAckTestAgent, SequenceId: batchIDAssigned | 5, Events: ev}
	fs.recv <- &v1.EventBatch{AgentId: batchAckTestAgent, SequenceId: batchIDAssigned | 6, Events: ev}
	go func() { _ = s.EventStream(fs) }()

	// ストリームは開いたまま、新しい通も来ない（半開きの古い側）。
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(sunk)
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(sunk) != 2 || sunk[0] != 5 || sunk[1] != 6 {
		t.Fatalf("開いたままのストリームで DB へ書いた ID = %v、want [5 6]（一度ずつ）", sunk)
	}
}

// Codex の指摘（#2548）: 途中の書き足しを本体のループの中で同期に書くと、DB が
// 詰まっている間、受領数・コマンド・keepalive の送信と停止の監視まで止まる。
func TestMidStreamIDWriteDoesNotBlockTheMainLoop(t *testing.T) {
	s := &Server{store: covStubStore{}, commander: covStubDispatcher{}, shutdown: make(chan struct{})}
	s.batchIDFlushEvery = 20 * time.Millisecond
	s.persistEvents = func(context.Context, string, []preppedEvent) error { return nil }
	stuck := make(chan struct{})
	defer close(stuck)
	var calls atomic.Int32
	s.batchIDSink = func(string, []int64) {
		if calls.Add(1) == 1 {
			<-stuck // DB が詰まっている
		}
	}
	fs := newFakeEventStream(batchAckTestAgent)
	defer fs.cancel()
	ev := []*v1.Event{{Id: "e", Type: v1.EventType_EVENT_TYPE_PROCESS}}
	go func() { _ = s.EventStream(fs) }()
	fs.recv <- &v1.EventBatch{AgentId: batchAckTestAgent, SequenceId: batchIDAssigned | 1, Events: ev}
	waitIngest(t, "1 通目の受領数", func() bool { return fs.acked.Load() >= 1 })
	waitIngest(t, "書き足しが詰まる", func() bool { return calls.Load() >= 1 })

	fs.recv <- &v1.EventBatch{AgentId: batchAckTestAgent, SequenceId: batchIDAssigned | 2, Events: ev}
	waitIngest(t, "DB が詰まっていても 2 通目の受領数が返る", func() bool { return fs.acked.Load() >= 2 })
}

func waitIngest(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("待ちきれません: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// 照合の DB に聞けなかった通は、保存する側に倒し（失うより重なる方）、
// 数える。以前は「保存していない」と同じ false で答え、ログ 1 行のほかに
// 痕跡が無かった（横断の検査 TestFailuresAreNotAnsweredWithAValue）。
func TestResentBatchLookupFailureIsCountedAndStored(t *testing.T) {
	pool, err := pgxpool.New(context.Background(), "postgres://nobody@127.0.0.1:1/none?connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	s := &Server{pool: pool}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	if _, err := s.batchAlreadyStored(ctx, nil, uuid.NewString(), 7); err == nil {
		t.Fatal("DB に聞けなかったのに error を返しません（保存していないと区別できません）")
	}
	read := func() float64 {
		var m dto.Metric
		if err := metrics.IngestionResentBatchLookupFailures.Write(&m); err != nil {
			t.Fatal(err)
		}
		return m.GetCounter().GetValue()
	}
	before := read()
	if s.resentBatchAlreadyStored(ctx, nil, uuid.NewString(), 7) {
		t.Fatal("照合できなかった通を保存済みと答えました（その通を失います）")
	}
	if got := read() - before; got != 1 {
		t.Fatalf("照合できなかった回数の増分 = %v、want 1", got)
	}
}
