package transport

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	v1 "github.com/edr-platform/proto/agent/v1"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/edr-platform/agent/internal/config"
)

// 受領待ちの帳簿: 累計数は「送った順の先頭から何通」で数える。
func TestInflightAckCountsFromTheFront(t *testing.T) {
	f := &inflight{}
	f.setMode(ackModeAcked)
	b := []*v1.EventBatch{{AgentId: "1"}, {AgentId: "2"}, {AgentId: "3"}}
	for _, x := range b {
		if ok, over := f.add(x); !ok || over {
			t.Fatal("add が断りました")
		}
	}
	f.ack(2)
	f.ack(1) // 古い数は無視
	if got := f.close(); len(got) != 1 || got[0].AgentId != "3" {
		t.Fatalf("残り = %v、want [3]", got)
	}
	if ok, _ := f.add(&v1.EventBatch{}); ok {
		t.Fatal("閉じた受領待ちに積めました（呼び手が退避へ書けなくなる）")
	}
}

// ヘッダを読む前に閉じたら、持っていた分は全部返す（失うより重なる）。
func TestInflightUnknownModeReturnsEverything(t *testing.T) {
	f := &inflight{}
	f.add(&v1.EventBatch{AgentId: "1"})
	f.ack(5) // 受領を返すと分かる前の数は使わない
	if got := f.close(); len(got) != 1 {
		t.Fatalf("残り %d 通、want 1", len(got))
	}
}

// 古いサーバと分かったら手放す（従来どおり）。
func TestInflightLegacyModeHoldsNothing(t *testing.T) {
	f := &inflight{}
	f.add(&v1.EventBatch{AgentId: "1"})
	f.setMode(ackModeLegacy)
	f.add(&v1.EventBatch{AgentId: "2"})
	if got := f.close(); len(got) != 0 {
		t.Fatalf("古いサーバなのに %d 通を書き戻そうとしました", len(got))
	}
}

// 通の ID: 付いていれば変えない（送り直しで同じ ID のまま）、無ければ付ける
// （古い agent が退避した通）、割った通には別々の ID が付く。
func TestBatchIDAssignment(t *testing.T) {
	old := &v1.EventBatch{SequenceId: 7} // collector の番号（印なし）
	ensureBatchID(old)
	if old.SequenceId&batchIDAssigned == 0 {
		t.Fatalf("古い番号の通に ID が付きません: %#x", old.SequenceId)
	}
	kept := old.SequenceId
	ensureBatchID(old)
	if old.SequenceId != kept {
		t.Fatal("既にある ID を付け直しました（送り直しが照合できなくなる）")
	}
	markResend(old)
	if old.SequenceId != kept|batchIDResend {
		t.Fatalf("送り直しの印 = %#x", old.SequenceId)
	}
	legacy := &v1.EventBatch{SequenceId: 7}
	markResend(legacy)
	if legacy.SequenceId != 7 {
		t.Fatal("ID の無い通に送り直しの印を付けました（サーバは印を読み違える）")
	}
	if a, b := newBatchID(), newBatchID(); a == b || a&batchIDResend != 0 {
		t.Fatalf("newBatchID: %#x %#x", a, b)
	}
}

func TestSplitPartsDoNotShareTheBatchID(t *testing.T) {
	b := &v1.EventBatch{SequenceId: newBatchID()}
	if p := withEvents(b, nil, nil); p.SequenceId != 0 {
		t.Fatalf("割った通が元の ID を引き継ぎました: %#x（2 通目以降がサーバで重なりとして捨てられる）", p.SequenceId)
	}
	legacy := &v1.EventBatch{SequenceId: 7}
	if p := withEvents(legacy, nil, nil); p.SequenceId != 7 {
		t.Fatal("印の無い番号は従来どおり写す")
	}
}

// failingStream は Send が必ず失敗するストリーム（半開きで watchdog が切った、など）。
type failingStream struct {
	v1.IngestionService_EventStreamClient
}

func (failingStream) Send(*v1.EventBatch) error { return errors.New("stream send timeout（試験）") }

// Codex の指摘（#2548）: 退避の吐き出しで送信が失敗したとき、サーバは受け取って
// いたかもしれない。退避に残る記録には**同じ ID と送り直しの印**が要る —— 元の
// 記録をそのまま残すと、次の接続で印なし（古い記録なら別の ID）で送り直され、
// サーバが重なりを落とせない。
func TestDrainSendFailureKeepsIDAndResendMarkInTheSpool(t *testing.T) {
	buf, err := NewRingBuffer(t.TempDir(), 10)
	if err != nil {
		t.Fatal(err)
	}
	c := NewGRPCClient(&config.Config{}, buf, nil)
	c.sendTimeout = time.Second
	// 古い agent が退避した通（ID の印なし）。
	if err := c.bufferBatch(&v1.EventBatch{SequenceId: 7, Events: []*v1.Event{{Id: "legacy-1"}}}); err != nil {
		t.Fatal(err)
	}
	var s v1.IngestionService_EventStreamClient = failingStream{}
	c.inflights.Store(s, &inflight{})
	c.stream = s

	c.drainBuffer(context.Background())

	raws, err := buf.ReadBatch(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(raws) != 1 {
		t.Fatalf("退避の記録 = %d 件、want 1（失わず、増やさない）", len(raws))
	}
	var got v1.EventBatch
	if err := protojson.Unmarshal(raws[0], &got); err != nil {
		t.Fatal(err)
	}
	if got.SequenceId&batchIDAssigned == 0 || got.SequenceId&batchIDResend == 0 {
		t.Fatalf("退避に残った通の sequence_id = %#x（ID と送り直しの印が要る）", got.SequenceId)
	}
	if len(got.Events) != 1 || got.Events[0].Id != "legacy-1" {
		t.Fatalf("退避に残った通の中身が違います: %v", got.Events)
	}
}

// drainOnceWithFailingSend は退避を 1 回吐き出す。送信は必ず失敗する。
func drainOnceWithFailingSend(t *testing.T, buf *RingBuffer) {
	t.Helper()
	c := NewGRPCClient(&config.Config{}, buf, nil)
	c.sendTimeout = time.Second
	var s v1.IngestionService_EventStreamClient = failingStream{}
	c.inflights.Store(s, &inflight{})
	c.stream = s
	c.drainBuffer(context.Background())
}

func spoolEventIDs(t *testing.T, buf *RingBuffer) []string {
	t.Helper()
	raws, err := buf.ReadBatch(100)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, r := range raws {
		var b v1.EventBatch
		if err := protojson.Unmarshal(r, &b); err != nil {
			t.Fatal(err)
		}
		for _, e := range b.Events {
			ids = append(ids, e.Id)
		}
	}
	return ids
}

// B12 と Codex の指摘（#2548）: 退避が上限近くだと、書き直しの Write が元の
// 記録の segment を追い出す。その後に Ack(1) すると**次の未送信の記録**を消す。
func TestDrainRewriteNearCapacityKeepsTheNextRecord(t *testing.T) {
	buf, err := NewRingBuffer(t.TempDir(), 10)
	if err != nil {
		t.Fatal(err)
	}
	buf.segTarget = 1 // 1 segment に 1 record
	buf.maxFiles = 2  // 書き直しの 1 本で先頭が追い出される
	c := NewGRPCClient(&config.Config{}, buf, nil)
	for _, id := range []string{"A", "B"} {
		if err := c.bufferBatch(&v1.EventBatch{SequenceId: 7, Events: []*v1.Event{{Id: id}}}); err != nil {
			t.Fatal(err)
		}
	}

	drainOnceWithFailingSend(t, buf)

	got := spoolEventIDs(t, buf)
	if len(got) != 2 || got[0] != "B" || got[1] != "A" {
		t.Fatalf("退避 = %v、want [B A]（A は書き直し。B は送っていないので残る）", got)
	}
}

// 前が全部追い出されて、書き直した通そのものが先頭になった場合。既に ID と
// 印の付いた通は書き直しても中身が同じになるので、中身だけで照合すると
// 書き直しを ack して失う。
func TestDrainRewriteDoesNotAckTheRewriteItself(t *testing.T) {
	buf, err := NewRingBuffer(t.TempDir(), 10)
	if err != nil {
		t.Fatal(err)
	}
	buf.segTarget = 1
	buf.maxFiles = 1
	c := NewGRPCClient(&config.Config{}, buf, nil)
	seq := batchIDAssigned | batchIDResend | 5
	if err := c.bufferBatch(&v1.EventBatch{SequenceId: seq, Events: []*v1.Event{{Id: "A"}}}); err != nil {
		t.Fatal(err)
	}

	drainOnceWithFailingSend(t, buf)

	if got := spoolEventIDs(t, buf); len(got) != 1 || got[0] != "A" {
		t.Fatalf("退避 = %v、want [A]（書き直した通を消してはいけない）", got)
	}
}

// 読んだ後・書き直す前に、元の記録が別の Write に追い出されていた場合。先頭は
// 別の記録なので ack しない。
func TestReplaceHeadLeavesAnUnrelatedHead(t *testing.T) {
	buf, err := NewRingBuffer(t.TempDir(), 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []string{"X", "Y"} {
		if err := buf.Write([]byte(r)); err != nil {
			t.Fatal(err)
		}
	}
	acked, err := buf.ReplaceHead([]byte("gone"), [][]byte{[]byte("gone'")})
	if err != nil || acked {
		t.Fatalf("acked=%v err=%v、want false（先頭は元の記録ではない）", acked, err)
	}
	raws, _ := buf.ReadBatch(10)
	if len(raws) != 3 || string(raws[0]) != "X" {
		t.Fatalf("退避 = %q、want [X Y gone']", raws)
	}
	// 先頭が元の記録なら外す。
	acked, err = buf.ReplaceHead([]byte("X"), [][]byte{[]byte("X'")})
	if err != nil || !acked {
		t.Fatalf("acked=%v err=%v、want true", acked, err)
	}
	raws, _ = buf.ReadBatch(10)
	if len(raws) != 3 || string(raws[0]) != "Y" {
		t.Fatalf("退避 = %q、want [Y gone' X']", raws)
	}
}

// 書き直した後に元の記録を読み返せなかったら、「もう先頭ではない」（false, nil）
// とは答えずに err を返す。元の記録は外さない。
func TestReplaceHeadSaysWhenItCannotReadTheHeadBack(t *testing.T) {
	dir := t.TempDir()
	buf, err := NewEncryptedRingBuffer(dir, 10, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if err := buf.Write([]byte("X")); err != nil {
		t.Fatal(err)
	}
	path := buf.segmentPath(0)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	b[len(b)-1] ^= 0xff
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	acked, err := buf.ReplaceHead([]byte("X"), [][]byte{[]byte("X'")})
	if acked || !errors.Is(err, ErrCorruptSegment) {
		t.Fatalf("acked=%v err=%v、want false と ErrCorruptSegment", acked, err)
	}
	if n := buf.Len(); n != 2 {
		t.Fatalf("退避 = %d 件、want 2（元の記録と書き直した通）", n)
	}
}

// 送り済みの位置の印: 無いのは普通のこと、壊れているのは誤り。
func TestLoadCursorTellsMissingFromBroken(t *testing.T) {
	dir := t.TempDir()
	buf, err := NewRingBuffer(dir, 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := buf.loadCursorLocked(); err != nil {
		t.Fatalf("印が無い: err=%v、want nil", err)
	}
	if err := os.WriteFile(filepath.Join(dir, cursorFile), []byte("壊れた"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := buf.loadCursorLocked(); err == nil {
		t.Fatal("壊れた印を、印が無いのと同じに扱っています")
	}
}
