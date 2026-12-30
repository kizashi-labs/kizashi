package transport

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	v1 "github.com/edr-platform/proto/agent/v1"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/edr-platform/agent/internal/config"
)

// B13 (2): agent のプロセスが落ちる（kill -9・OOM・電源断以外の異常終了）と、
// 受領待ち（メモリ上）の通は退避にも残らず失われていた。受領待ちは別の小さな
// 退避（journal）にも書き、受領されたら外す。次に起きたとき journal に残って
// いた通を送り直しの印つきで退避へ移す。
//
// 受領を返さないサーバへ送り、Close も retireStream も呼ばずに（＝落ちた）
// 同じディレクトリで新しい client を作る。
func TestUnackedBatchSurvivesAnAgentCrash(t *testing.T) {
	srv := newAckFakeServer(false, true)
	srv.noAckFirst = true
	c, _ := startAckFake(t, srv)
	jdir := filepath.Join(t.TempDir(), "inflight")
	j, err := NewRingBuffer(jdir, 128)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.UseInflightJournal(j); err != nil {
		t.Fatal(err)
	}
	runClient(t, c)
	waitFor(t, 5*time.Second, "1 本目のストリームが開く", func() bool { return streamOpen(c) })
	if err := c.SendEvents(context.Background(), oneEventBatch("crash-1")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, "サーバが通を受け取る", func() bool { return len(srv.seqsOf("crash-1")) == 1 })
	sent := srv.seqsOf("crash-1")[0]
	// 落ちた: 受領待ちを書き戻す処理（retireStream・Close）は走らせない。
	// ctx を切ると closeConn が書き戻すので、古い client は動かしたまま、
	// 起き直した client で同じ journal のディレクトリを開き直す。
	spool2, err := NewRingBuffer(t.TempDir(), 10)
	if err != nil {
		t.Fatal(err)
	}
	j2, err := NewRingBuffer(jdir, 128)
	if err != nil {
		t.Fatal(err)
	}
	c2 := NewGRPCClient(c.cfg, spool2, nil)
	if err := c2.UseInflightJournal(j2); err != nil {
		t.Fatal(err)
	}

	raws, err := spool2.ReadBatch(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(raws) != 1 {
		t.Fatalf("起き直した後の退避 = %d 通、want 1（受領されなかった通）", len(raws))
	}
	var b v1.EventBatch
	if err := protojson.Unmarshal(raws[0], &b); err != nil {
		t.Fatal(err)
	}
	if b.SequenceId != sent|batchIDResend {
		t.Fatalf("移した通の sequence_id = %#x、want %#x（同じ ID ＋送り直しの印）", b.SequenceId, sent|batchIDResend)
	}
	if n := j2.Len(); n != 0 {
		t.Fatalf("移した後の journal = %d 通、want 0", n)
	}
}

// 受領された通は journal から外れる（起き直しても送り直さない）。
func TestAckedBatchLeavesTheJournal(t *testing.T) {
	srv := newAckFakeServer(false, true)
	c, _ := startAckFake(t, srv)
	j, err := NewRingBuffer(filepath.Join(t.TempDir(), "inflight"), 128)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.UseInflightJournal(j); err != nil {
		t.Fatal(err)
	}
	runClient(t, c)
	waitFor(t, 5*time.Second, "ストリームが開く", func() bool { return streamOpen(c) })
	for _, id := range []string{"a", "b", "c"} {
		if err := c.SendEvents(context.Background(), oneEventBatch(id)); err != nil {
			t.Fatal(err)
		}
	}
	waitFor(t, 5*time.Second, "受領されて journal が空になる", func() bool { return currentPending(c) == 0 && j.Len() == 0 })
}

// ストリームが切れて受領待ちを退避へ書き戻したら、journal からも外す（外さないと
// 次に起きたとき同じ通をもう一度送り直す）。
func TestRequeuedBatchLeavesTheJournal(t *testing.T) {
	srv := newAckFakeServer(true, true)
	c, _ := startAckFake(t, srv)
	j, err := NewRingBuffer(filepath.Join(t.TempDir(), "inflight"), 128)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.UseInflightJournal(j); err != nil {
		t.Fatal(err)
	}
	runClient(t, c)
	waitFor(t, 5*time.Second, "1 本目のストリームが開く", func() bool { return streamOpen(c) })
	if err := c.SendEvents(context.Background(), oneEventBatch("rq-1")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, "journal に書かれる", func() bool { return j.Len() == 1 })
	close(srv.cut)
	waitFor(t, 15*time.Second, "送り直しが届いて journal が空になる", func() bool {
		return srv.count("rq-1") >= 1 && j.Len() == 0
	})
}

// journal に書けなかった通は数えない（先頭から何通、の数がずれない）。
func TestInflightCountsOnlyJournaledBatches(t *testing.T) {
	n := 0
	f := &inflight{journal: func(*v1.EventBatch) bool { n++; return n != 2 }}
	f.setMode(ackModeAcked)
	for i := 0; i < 3; i++ {
		f.add(&v1.EventBatch{})
	}
	if got := f.ack(2); got != 1 {
		t.Fatalf("先頭 2 通のうち journal に書いた数 = %d、want 1", got)
	}
	if _, got := f.closeJournaled(); got != 1 {
		t.Fatalf("残り 1 通のうち journal に書いた数 = %d、want 1", got)
	}
}

// Codex の指摘（#2548）: 起動時に journal の残りを退避へ移せなかったのに、その
// journal を新しい受領待ちに使うと、受領のたびに外すのは先頭の古い残りになり、
// 移すはずだった通が消える。移し切れなかったら、この回は journal を使わない。
func TestJournalWithLeftoversIsNotReusedWhenItCannotBeMoved(t *testing.T) {
	jdir := filepath.Join(t.TempDir(), "inflight")
	j, err := NewRingBuffer(jdir, 128)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Write([]byte(`{"sequenceId":"9","events":[{"id":"left"}]}`)); err != nil {
		t.Fatal(err)
	}
	spoolDir := filepath.Join(t.TempDir(), "spool")
	spool, err := NewRingBuffer(spoolDir, 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(spoolDir); err != nil { // 退避に書けない
		t.Fatal(err)
	}
	c := NewGRPCClient(&config.Config{}, spool, nil)
	if err := c.UseInflightJournal(j); err == nil {
		t.Fatal("移し切れなかったのに、使えると答えています")
	}
	if c.journal.Load() != nil {
		t.Fatal("移し切れなかった journal を新しい受領待ちに使っています（残りを先頭から外して失います）")
	}
	if n := j.Len(); n != 1 {
		t.Fatalf("journal の残り = %d、want 1（次に起きたときに移す）", n)
	}
}

// Codex の指摘（#2548）: 切れて受領待ちを退避へ書き戻すとき、退避に書けなかった
// 通まで journal から外していた。journal にしか残っていない通が消える。書き戻せ
// なかったら journal に残し、この回はもう journal を使わない（残りのある journal
// に足すと、受領のたびに外すのが先頭の残りになる）。
func TestRequeueFailureKeepsTheJournal(t *testing.T) {
	j, err := NewRingBuffer(filepath.Join(t.TempDir(), "inflight"), 128)
	if err != nil {
		t.Fatal(err)
	}
	spoolDir := filepath.Join(t.TempDir(), "spool")
	spool, err := NewRingBuffer(spoolDir, 10)
	if err != nil {
		t.Fatal(err)
	}
	c := NewGRPCClient(&config.Config{}, spool, nil)
	if err := c.UseInflightJournal(j); err != nil {
		t.Fatal(err)
	}
	var s v1.IngestionService_EventStreamClient = failingStream{}
	fl := &inflight{journal: c.journalWriter()}
	c.inflights.Store(s, fl)
	fl.setMode(ackModeAcked)
	fl.add(oneEventBatch("keep-1"))
	fl.add(oneEventBatch("keep-2"))
	if n := j.Len(); n != 2 {
		t.Fatalf("journal = %d、want 2", n)
	}
	if err := os.RemoveAll(spoolDir); err != nil { // 退避に書けない
		t.Fatal(err)
	}

	c.retireStream(s)

	if n := j.Len(); n != 2 {
		t.Fatalf("書き戻せなかった通を journal から外しました: 残り %d、want 2", n)
	}
	if c.journalWriter() != nil {
		t.Fatal("残りのある journal を、この後の受領待ちに使おうとしています")
	}
}
