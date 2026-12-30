package ingestion

import (
	"context"
	"errors"
	"os"
	"testing"

	v1 "github.com/edr-platform/proto/agent/v1"
	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/store"
	"github.com/edr-platform/server/internal/store/dbtest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

// 手動の操作（プロセス終了・検疫・復元）の流れが、記録 → ACK → 完了 で
// 閉じること（2026-12-18 の見直し A4）。
//
// api は記録の行を先に開き（AgentHandler.dispatchRecorded が
// ResponseActionStore.Record を呼ぶ）、その ID を payload の command_id に
// 載せる。中継はそれを端末へのコマンドの ID にし（cmd/ingestion の
// relayNATSCommand）、端末は同じ ID で ACK を返す。ここではその ACK を
// applyCommandAcks に渡し、行が success / failure に閉じることを見る。
//
// ★TEST_DATABASE_URL が無い環境では skip になる（CI の DB 付きジョブで走る）。
func TestManualCommandAckClosesItsRecord(t *testing.T) {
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
	db, err := store.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	ra := store.NewResponseActionStore(db)
	s := &Server{pool: pool}

	seed := func(host string) string {
		var id string
		if err := pool.QueryRow(ctx,
			`INSERT INTO agents (hostname, os_type, status, last_seen, enrolled_at)
			 VALUES ($1, 'linux', 'online', NOW(), NOW()) RETURNING id::text`,
			host+"-"+uuid.NewString()[:8]).Scan(&id); err != nil {
			t.Fatalf("seed agent: %v", err)
		}
		t.Cleanup(func() {
			_, _ = pool.Exec(context.Background(), `DELETE FROM response_actions WHERE agent_id = $1::uuid`, id)
			_, _ = pool.Exec(context.Background(), `DELETE FROM agents WHERE id = $1::uuid`, id)
		})
		return id
	}
	agent, other := seed("a4-ack"), seed("a4-ack-other")

	record := func(action string) string {
		id, err := ra.Record(ctx, agent, action, store.StatusDispatched, "operator", map[string]string{"k": "v"})
		if err != nil {
			t.Fatalf("Record(%s): %v", action, err)
		}
		return id
	}
	statusOf := func(id string) (string, string) {
		var st string
		var msg *string
		if err := pool.QueryRow(ctx, `SELECT status_text, error_msg FROM response_actions WHERE id = $1`, id).Scan(&st, &msg); err != nil {
			t.Fatalf("read %s: %v", id, err)
		}
		if msg == nil {
			return st, ""
		}
		return st, *msg
	}
	unmatched := func(reason string) float64 {
		return counterValue(metrics.IngestionCommandAcksUnmatched.WithLabelValues(reason))
	}

	kill, quarantine, restore := record("kill_process"), record("quarantine_file"), record("restore_file")

	// 別の端末が行の ID を名乗っても閉じない。
	beforeNoRecord := unmatched(ackUnmatchedNoRecord)
	s.applyCommandAcks(ctx, other, []*v1.CommandAck{{CommandId: kill, Status: v1.CommandAck_ACK_STATUS_SUCCESS}})
	if st, _ := statusOf(kill); st != store.StatusDispatched {
		t.Fatalf("別の端末の ACK で行が %q になりました。**他の端末の結果を書き換えられます**", st)
	}
	if got := unmatched(ackUnmatchedNoRecord) - beforeNoRecord; got != 1 {
		t.Fatalf("結び付かなかった ACK（no_record）の増分 = %v、want 1", got)
	}

	s.applyCommandAcks(ctx, agent, []*v1.CommandAck{
		{CommandId: kill, Status: v1.CommandAck_ACK_STATUS_SUCCESS},
		{CommandId: quarantine, Status: v1.CommandAck_ACK_STATUS_SUCCESS, Result: []byte("q-1")},
		{CommandId: restore, Status: v1.CommandAck_ACK_STATUS_FAILED, Error: "restore q-1: not found"},
	})
	for id, want := range map[string]string{kill: store.StatusSuccess, quarantine: store.StatusSuccess, restore: store.StatusFailure} {
		if st, _ := statusOf(id); st != want {
			t.Fatalf("行 %s の状態 = %q、want %q。**手で行った操作が期限切れに見えます**", id, st, want)
		}
	}
	if _, msg := statusOf(restore); msg != "restore q-1: not found" {
		t.Fatalf("失敗の理由が残っていません: %q", msg)
	}

	// 確定済みの行に遅れて届いた ACK は書き換えず、数える。
	beforeFinal := unmatched(ackUnmatchedAlreadyFinal)
	s.applyCommandAcks(ctx, agent, []*v1.CommandAck{{CommandId: restore, Status: v1.CommandAck_ACK_STATUS_SUCCESS}})
	if st, _ := statusOf(restore); st != store.StatusFailure {
		t.Fatalf("確定済みの行が %q に書き換わりました", st)
	}
	if got := unmatched(ackUnmatchedAlreadyFinal) - beforeFinal; got != 1 {
		t.Fatalf("already_final の増分 = %v、want 1", got)
	}
}

// 記録の行の形ですらない ID（以前の中継の `nats-<件名>`）の ACK は、DB に
// 投げずに数える。投げると uuid の型で落ち、「記録に失敗しました」に紛れる。
//
// DB は要らない。pool は接続しない宛先で作る（pgxpool は使うまで繋がない）
// —— もし DB へ投げれば接続に失敗して数えられず、この試験が落ちる。
func TestNonRecordIDAckIsCountedNotSilent(t *testing.T) {
	pool, err := pgxpool.New(context.Background(), "postgres://nobody@127.0.0.1:1/none?connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	s := &Server{pool: pool}
	before := counterValue(metrics.IngestionCommandAcksUnmatched.WithLabelValues(ackUnmatchedNotRecordID))
	s.applyCommandAcks(context.Background(), uuid.NewString(), []*v1.CommandAck{
		{CommandId: "nats-commands.agent.restore_file", Status: v1.CommandAck_ACK_STATUS_SUCCESS},
	})
	if got := counterValue(metrics.IngestionCommandAcksUnmatched.WithLabelValues(ackUnmatchedNotRecordID)) - before; got != 1 {
		t.Fatalf("not_record_id の増分 = %v、want 1。**結び付かない ACK が黙って消えます**", got)
	}
}

func counterValue(m prometheus.Metric) float64 {
	var out dto.Metric
	if err := m.Write(&out); err != nil {
		return -1
	}
	return out.GetCounter().GetValue()
}

// B13 × A4: 保存に失敗して送り直させる通（受領通知を求めた agent）では、相乗り
// してきたコマンドの ACK もまだ当てない。当てると送り直しでもう一度当たり、
// 2 回目は確定済みの行として already_final に数えられる（結び付かなかった ACK
// が増えたように見える）。保存できた回に一度だけ当てる。
func TestCommandAckIsAppliedOnceWhenTheBatchIsResent(t *testing.T) {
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
	db, err := store.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	var agent string
	if err := pool.QueryRow(ctx,
		`INSERT INTO agents (hostname, os_type, status, last_seen, enrolled_at)
		 VALUES ($1, 'linux', 'online', NOW(), NOW()) RETURNING id::text`,
		"b13-ack-"+uuid.NewString()[:8]).Scan(&agent); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM response_actions WHERE agent_id = $1::uuid`, agent)
		_, _ = pool.Exec(context.Background(), `DELETE FROM agents WHERE id = $1::uuid`, agent)
	})
	kill, err := store.NewResponseActionStore(db).Record(ctx, agent, "kill_process", store.StatusDispatched, "operator", map[string]string{"k": "v"})
	if err != nil {
		t.Fatal(err)
	}
	statusOf := func() string {
		var st string
		if err := pool.QueryRow(ctx, `SELECT status_text FROM response_actions WHERE id = $1`, kill).Scan(&st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	finalBefore := counterValue(metrics.IngestionCommandAcksUnmatched.WithLabelValues(ackUnmatchedAlreadyFinal))

	dbDown := true
	s := &Server{pool: pool}
	s.persistEvents = func(context.Context, string, []preppedEvent) error {
		if dbDown {
			return errors.New("DB に届きません（試験）")
		}
		return nil
	}
	batch := &v1.EventBatch{AgentId: agent,
		Acks: []*v1.CommandAck{{CommandId: kill, Status: v1.CommandAck_ACK_STATUS_SUCCESS}}}

	if err := s.publishEventBatch(ctx, agent, batch, true); err == nil {
		t.Fatal("保存に失敗した通はエラーを返すはず")
	}
	if st := statusOf(); st != store.StatusDispatched {
		t.Fatalf("送り直させる通の ACK を当てました（行 = %q）。送り直しでもう一度当たります", st)
	}
	dbDown = false
	if err := s.publishEventBatch(ctx, agent, batch, true); err != nil {
		t.Fatal(err)
	}
	if st := statusOf(); st != store.StatusSuccess {
		t.Fatalf("送り直しで ACK が当たっていません（行 = %q）", st)
	}
	if got := counterValue(metrics.IngestionCommandAcksUnmatched.WithLabelValues(ackUnmatchedAlreadyFinal)) - finalBefore; got != 0 {
		t.Fatalf("already_final の増分 = %v、want 0", got)
	}
}
