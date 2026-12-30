package ingestion

import (
	"context"
	"encoding/json"
	"os"
	"testing"

	v1 "github.com/edr-platform/proto/agent/v1"
	"github.com/edr-platform/server/internal/store/dbtest"
	"github.com/google/uuid"
)

// フォレンジックのジョブが端末へ届く形（CollectArtifact の target に JSON）。
// 以前は api が誰も購読しない件名に出していて、この case も無かった。
func TestForensicsJobIsCarriedInCollectArtifact(t *testing.T) {
	payload := json.RawMessage(`{"type":"forensics_job","job_id":"fj-1","job_type":"process_list","process_id":0}`)
	sc := commandToProto(&Command{ID: "fj-1", Type: "forensics_job", Payload: payload}, nil)
	if sc == nil || sc.GetCommandId() != "fj-1" {
		t.Fatalf("コマンドになりません: %+v", sc)
	}
	ca := sc.GetCollectArtifact()
	if ca == nil || ca.GetTarget() != string(payload) {
		t.Fatalf("target に payload がそのまま載っていません: %+v", ca)
	}
}

// 結果は CommandAck で返り、**そのジョブの端末からのものだけ**を書く。
func TestForensicsAckIsRecordedOnlyFromItsAgent(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := dbtest.NewSystemPool(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	s := &Server{pool: pool}

	agent, other := uuid.NewString(), uuid.NewString()
	ok, failed := "fj-ack-ok-"+uuid.NewString()[:6], "fj-ack-ng-"+uuid.NewString()[:6]
	for _, id := range []string{ok, failed} {
		if _, err := pool.Exec(ctx, `INSERT INTO forensics_jobs (id, agent_id, type, status) VALUES ($1, $2, 'process_list', 'pending')`, id, agent); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM forensics_jobs WHERE id IN ($1, $2)`, ok, failed)
	})

	// 別の端末がジョブの ID を名乗っても書かない
	s.applyCommandAcks(ctx, other, []*v1.CommandAck{{CommandId: ok, Status: v1.CommandAck_ACK_STATUS_SUCCESS, Result: []byte("forged")}})
	s.applyCommandAcks(ctx, agent, []*v1.CommandAck{
		{CommandId: ok, Status: v1.CommandAck_ACK_STATUS_SUCCESS, Result: []byte(`{"processes":[]}`)},
		{CommandId: failed, Status: v1.CommandAck_ACK_STATUS_FAILED, Error: "process 42 not found"},
	})
	// 終わったジョブは書き換えない
	s.applyCommandAcks(ctx, agent, []*v1.CommandAck{{CommandId: ok, Status: v1.CommandAck_ACK_STATUS_SUCCESS, Result: []byte("late")}})

	var status, data, errMsg string
	if err := pool.QueryRow(ctx, `SELECT status, convert_from(artifact_data, 'UTF8') FROM forensics_jobs WHERE id=$1`, ok).Scan(&status, &data); err != nil {
		t.Fatal(err)
	}
	if status != "done" || data != `{"processes":[]}` {
		t.Fatalf("成功の ack: status=%q data=%q", status, data)
	}
	if err := pool.QueryRow(ctx, `SELECT status, COALESCE(error_msg,'') FROM forensics_jobs WHERE id=$1`, failed).Scan(&status, &errMsg); err != nil {
		t.Fatal(err)
	}
	if status != "failed" || errMsg != "process 42 not found" {
		t.Fatalf("失敗の ack: status=%q error=%q", status, errMsg)
	}
}

// 端末へ送り出すジョブは running になる（そのジョブの端末に送るときだけ）。
// もう pending でないジョブ（期限切れで失敗にしたもの）は送らない。
func TestForensicsJobIsMarkedRunningWhenSent(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := dbtest.NewSystemPool(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	s := &Server{pool: pool}

	agent, other := uuid.NewString(), uuid.NewString()
	id := "fj-sent-" + uuid.NewString()[:6]
	if _, err := pool.Exec(ctx, `INSERT INTO forensics_jobs (id, agent_id, type, status) VALUES ($1, $2, 'process_list', 'pending')`, id, agent); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM forensics_jobs WHERE id = $1`, id) })

	status := func() string {
		var st string
		if err := pool.QueryRow(ctx, `SELECT status FROM forensics_jobs WHERE id = $1`, id).Scan(&st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	if s.claimForensicsJob(ctx, other, id) {
		t.Fatal("別の端末へ送ってよいと答えました")
	}
	if got := status(); got != "pending" {
		t.Fatalf("別の端末への送信で %q になりました", got)
	}
	if !s.claimForensicsJob(ctx, agent, id) {
		t.Fatal("pending のジョブを送らないと答えました")
	}
	if got := status(); got != "running" {
		t.Fatalf("送信後の状態 = %q, want running", got)
	}
	var started bool
	if err := pool.QueryRow(ctx, `SELECT started_at IS NOT NULL FROM forensics_jobs WHERE id = $1`, id).Scan(&started); err != nil {
		t.Fatal(err)
	}
	if !started {
		t.Error("送り出した時刻（started_at）が残っていません。期限をそこから数えられません")
	}

	// 期限切れで失敗にしたジョブは、端末が戻ってきても送らない。
	if _, err := pool.Exec(ctx, `UPDATE forensics_jobs SET status = 'failed' WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	if s.claimForensicsJob(ctx, agent, id) {
		t.Error("失敗にしたジョブを送ってよいと答えました（端末の取得は捨てられるだけ）")
	}
	if got := status(); got != "failed" {
		t.Errorf("失敗にしたジョブが %q に戻りました", got)
	}
}
