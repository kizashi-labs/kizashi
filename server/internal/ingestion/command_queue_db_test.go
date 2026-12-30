package ingestion

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	v1 "github.com/edr-platform/proto/agent/v1"
	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/store/dbtest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// 見直し B11 の送り箱（agent_command_queue）を、実 DB で確かめる。
//
// ★TEST_DATABASE_URL が無い環境では skip になる（CI の DB 付きジョブで走る）。
func commandQueueTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	pool, err := dbtest.NewSystemPool(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func queueTestAgent(t *testing.T, pool *pgxpool.Pool) string {
	t.Helper()
	agent := uuid.NewString()
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM agent_command_queue WHERE agent_id = $1`, agent)
	})
	return agent
}

func queueEvent(event string) float64 {
	return counterValue(metrics.IngestionCommandQueue.WithLabelValues(event))
}

func sendAll(sent *[]string) func(*v1.ServerCommand) error {
	return func(c *v1.ServerCommand) error {
		*sent = append(*sent, c.GetCommandId())
		return nil
	}
}

// ingestion の再起動を挟んでも、送っていないコマンドが届く。
//
// 以前はメモリのキューだけで、中継は積んだ時点で JetStream に Ack していた。
// 再起動すると JetStream にもメモリにも残らなかった。
func TestUnsentCommandSurvivesIngestionRestart(t *testing.T) {
	pool := commandQueueTestPool(t)
	agent := queueTestAgent(t, pool)

	before := NewDBCommandQueue(pool, 0) // 再起動前のプロセス
	if err := before.Enqueue(agent, killCmd("restart-1")); err != nil {
		t.Fatal(err)
	}
	if err := before.Enqueue(agent, killCmd("restart-2")); err != nil {
		t.Fatal(err)
	}

	after := NewDBCommandQueue(pool, 0) // 再起動後: メモリは空
	s := &Server{commander: after}
	var sent []string
	if err := s.deliverCommands(context.Background(), sendAll(&sent), agent); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 2 || sent[0] != "restart-1" || sent[1] != "restart-2" {
		t.Fatalf("再起動後に届いたもの = %v、want [restart-1 restart-2]", sent)
	}
}

// Send の失敗で消えない。失敗した 1 件と後ろは、次の接続（別のプロセスでも）で
// 積まれた順に届き、resent と数える。
func TestSendFailureIsRetriedFromTheOutbox(t *testing.T) {
	pool := commandQueueTestPool(t)
	agent := queueTestAgent(t, pool)
	q := NewDBCommandQueue(pool, 0)
	for _, id := range []string{"sf-1", "sf-2", "sf-3"} {
		if err := q.Enqueue(agent, killCmd(id)); err != nil {
			t.Fatal(err)
		}
	}

	s := &Server{commander: q}
	var sent []string
	err := s.deliverCommands(context.Background(), func(c *v1.ServerCommand) error {
		if len(sent) == 1 {
			return errors.New("transport is closing")
		}
		sent = append(sent, c.GetCommandId())
		return nil
	}, agent)
	if err == nil || len(sent) != 1 {
		t.Fatalf("err=%v sent=%v、want error と [sf-1]", err, sent)
	}

	resentBefore := queueEvent(cmdQueueResent)
	s2 := &Server{commander: NewDBCommandQueue(pool, 0)}
	sent = nil
	if err := s2.deliverCommands(context.Background(), sendAll(&sent), agent); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 2 || sent[0] != "sf-2" || sent[1] != "sf-3" {
		t.Fatalf("次の接続で届いたもの = %v、want [sf-2 sf-3]（Send の失敗で消えています）", sent)
	}
	if got := queueEvent(cmdQueueResent) - resentBefore; got != 2 {
		t.Fatalf("resent の増分 = %v、want 2", got)
	}

	// 送れたものは送り直さない。
	sent = nil
	if err := s2.deliverCommands(context.Background(), sendAll(&sent), agent); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 0 {
		t.Fatalf("送れたコマンドをもう一度送りました: %v", sent)
	}
}

// 端末が ACK したコマンドは、送っていなくても送らない。
func TestAckedCommandIsNotResent(t *testing.T) {
	pool := commandQueueTestPool(t)
	agent := queueTestAgent(t, pool)
	q := NewDBCommandQueue(pool, 0)
	if err := q.Enqueue(agent, killCmd("ack-1")); err != nil {
		t.Fatal(err)
	}
	s := &Server{commander: q}
	s.applyCommandAcks(context.Background(), agent, []*v1.CommandAck{{CommandId: "ack-1", Status: v1.CommandAck_ACK_STATUS_SUCCESS}})

	var sent []string
	if err := s.deliverCommands(context.Background(), sendAll(&sent), agent); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 0 {
		t.Fatalf("ACK 済みのコマンドを送りました: %v", sent)
	}
	var acked bool
	if err := pool.QueryRow(context.Background(),
		`SELECT acked_at IS NOT NULL FROM agent_command_queue WHERE agent_id = $1 AND id = 'ack-1'`, agent).Scan(&acked); err != nil {
		t.Fatal(err)
	}
	if !acked {
		t.Fatal("acked_at が書かれていません")
	}
}

// 借りている間は別のストリームに渡さない。借りたまま落ちた台の分は、借りの
// 期限が過ぎれば別のストリームが送る（消えない）。
func TestLeaseHidesFromOthersUntilItLapses(t *testing.T) {
	pool := commandQueueTestPool(t)
	agent := queueTestAgent(t, pool)
	crashed := NewDBCommandQueue(pool, 0)
	crashed.lease = 300 * time.Millisecond
	if err := crashed.Enqueue(agent, killCmd("lease-1")); err != nil {
		t.Fatal(err)
	}
	got, err := crashed.Claim(context.Background(), agent)
	if err != nil || len(got) != 1 {
		t.Fatalf("Claim = %v, %v", got, err)
	}
	// ここで台が落ちた（Sent も Release も呼ばれない）。

	other := NewDBCommandQueue(pool, 0)
	if got, err := other.Claim(context.Background(), agent); err != nil || len(got) != 0 {
		t.Fatalf("借りている最中の行を別のストリームが借りました: %v, %v（二重に送ります）", got, err)
	}
	time.Sleep(500 * time.Millisecond)
	got, err = other.Claim(context.Background(), agent)
	if err != nil || len(got) != 1 || got[0].ID != "lease-1" {
		t.Fatalf("借りの期限の後に借りられません: %v, %v（落ちた台の分が消えています）", got, err)
	}
	if got[0].Attempts != 2 {
		t.Fatalf("attempts = %d、want 2", got[0].Attempts)
	}
}

// 期限までに送れなかった行は送らず、Prune が捨てて expired_unsent と数える。
func TestExpiredCommandIsNotSentAndIsCounted(t *testing.T) {
	pool := commandQueueTestPool(t)
	agent := queueTestAgent(t, pool)
	q := NewDBCommandQueue(pool, 0)
	if err := q.Enqueue(agent, killCmd("exp-1")); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(context.Background(),
		`UPDATE agent_command_queue SET expires_at = now() - interval '1 second' WHERE agent_id = $1`, agent); err != nil {
		t.Fatal(err)
	}
	if got, err := q.Claim(context.Background(), agent); err != nil || len(got) != 0 {
		t.Fatalf("期限切れの行を借りました: %v, %v", got, err)
	}
	before := queueEvent(cmdQueueExpiredUnsent)
	if _, err := q.Prune(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := queueEvent(cmdQueueExpiredUnsent) - before; got < 1 {
		t.Fatalf("expired_unsent が増えていません（黙って消しています）: %v", got)
	}
	var n int
	if err := pool.QueryRow(context.Background(),
		`SELECT count(*) FROM agent_command_queue WHERE agent_id = $1`, agent).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("期限切れの行が残っています: %d", n)
	}
}

// JetStream が送り直した通（同じ ID）は 1 件にまとまる。
func TestDuplicateEnqueueIsOneRow(t *testing.T) {
	pool := commandQueueTestPool(t)
	agent := queueTestAgent(t, pool)
	q := NewDBCommandQueue(pool, 0)
	dupBefore := queueEvent(cmdQueueDuplicate)
	for i := 0; i < 2; i++ {
		if err := q.Enqueue(agent, killCmd("dup-1")); err != nil {
			t.Fatal(err)
		}
	}
	got, err := q.Claim(context.Background(), agent)
	if err != nil || len(got) != 1 {
		t.Fatalf("Claim = %v, %v、want 1 件", got, err)
	}
	if d := queueEvent(cmdQueueDuplicate) - dupBefore; d != 1 {
		t.Fatalf("duplicate の増分 = %v、want 1", d)
	}
}

// 先に積まれた行を誰かが借りている間は、後ろの行を先に送らない。
// isolate を借りた台が落ちた後、unisolate を先に送ると、期限の後に isolate が
// 届いて端末が隔離されたままになる（Codex の指摘）。
func TestLaterCommandDoesNotOvertakeAHeldEarlierOne(t *testing.T) {
	pool := commandQueueTestPool(t)
	agent := queueTestAgent(t, pool)
	crashed := NewDBCommandQueue(pool, 0)
	crashed.lease = 400 * time.Millisecond
	iso := &Command{ID: "ord-1-isolate", Type: "isolate", Payload: []byte(`{"reason":"r"}`), IssuedAt: time.Now()}
	if err := crashed.Enqueue(agent, iso); err != nil {
		t.Fatal(err)
	}
	if got, err := crashed.Claim(context.Background(), agent); err != nil || len(got) != 1 {
		t.Fatalf("Claim = %v, %v", got, err)
	}
	// 借りた台が落ちた。そのあと解除が積まれる。
	un := &Command{ID: "ord-2-unisolate", Type: "unisolate", Payload: []byte(`{"reason":"r"}`), IssuedAt: time.Now()}
	if err := crashed.Enqueue(agent, un); err != nil {
		t.Fatal(err)
	}
	other := NewDBCommandQueue(pool, 0)
	if got, err := other.Claim(context.Background(), agent); err != nil || len(got) != 0 {
		t.Fatalf("先の isolate が借りられている間に後ろを借りました: %v, %v（順序が逆転します）", got, err)
	}
	time.Sleep(600 * time.Millisecond)
	got, err := other.Claim(context.Background(), agent)
	if err != nil || len(got) != 2 || got[0].ID != "ord-1-isolate" || got[1].ID != "ord-2-unisolate" {
		t.Fatalf("借りの期限の後 = %v, %v、want [isolate unisolate] の順", ids(got), err)
	}
}

// 借りの期限が切れて別の者が借り直した行は、元の者が Hold できない（送らない）。
func TestHoldFailsAfterAnotherStreamReclaims(t *testing.T) {
	pool := commandQueueTestPool(t)
	agent := queueTestAgent(t, pool)
	slow := NewDBCommandQueue(pool, 0)
	slow.lease = 300 * time.Millisecond
	if err := slow.Enqueue(agent, killCmd("fence-1")); err != nil {
		t.Fatal(err)
	}
	mine, err := slow.Claim(context.Background(), agent)
	if err != nil || len(mine) != 1 {
		t.Fatalf("Claim = %v, %v", mine, err)
	}
	if ok, err := slow.Hold(context.Background(), agent, mine[0]); err != nil || !ok {
		t.Fatalf("借りている最中の Hold = %v, %v、want true", ok, err)
	}
	time.Sleep(500 * time.Millisecond)
	other := NewDBCommandQueue(pool, 0)
	theirs, err := other.Claim(context.Background(), agent)
	if err != nil || len(theirs) != 1 {
		t.Fatalf("借り直し = %v, %v", theirs, err)
	}
	if ok, err := slow.Hold(context.Background(), agent, mine[0]); err != nil || ok {
		t.Fatalf("借り直された行を元の者が Hold できました（%v, %v）。二重に送ります", ok, err)
	}
	if ok, err := other.Hold(context.Background(), agent, theirs[0]); err != nil || !ok {
		t.Fatalf("借り直した者の Hold = %v, %v、want true", ok, err)
	}
}

func ids(cs []*Command) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.ID
	}
	return out
}

// 寿命を過ぎた行は、借りが残っていても送る直前の Hold で止まる（遅れた kill を撃たない）。
func TestHoldRefusesAnExpiredCommand(t *testing.T) {
	pool := commandQueueTestPool(t)
	agent := queueTestAgent(t, pool)
	q := NewDBCommandQueue(pool, 0)
	if err := q.Enqueue(agent, killCmd("hold-exp")); err != nil {
		t.Fatal(err)
	}
	got, err := q.Claim(context.Background(), agent)
	if err != nil || len(got) != 1 {
		t.Fatalf("Claim = %v, %v", got, err)
	}
	if _, err := pool.Exec(context.Background(),
		`UPDATE agent_command_queue SET expires_at = now() - interval '1 second' WHERE agent_id = $1`, agent); err != nil {
		t.Fatal(err)
	}
	if ok, err := q.Hold(context.Background(), agent, got[0]); err != nil || ok {
		t.Fatalf("寿命を過ぎた行を Hold できました（%v, %v）。遅れた kill_process を撃ちます", ok, err)
	}
}

// 借りが切れて送らなかったフォレンジックのジョブは pending のまま残る
// （先に running にすると二度と送られない。Codex の指摘）。
func TestForensicsJobStaysPendingWhenTheLeaseIsLost(t *testing.T) {
	pool := commandQueueTestPool(t)
	ctx := context.Background()
	var agent string
	if err := pool.QueryRow(ctx, `INSERT INTO agents (hostname, os_type, status, last_seen, enrolled_at)
		 VALUES ($1, 'linux', 'online', NOW(), NOW()) RETURNING id::text`, "b11-fj-"+uuid.NewString()[:8]).Scan(&agent); err != nil {
		t.Fatal(err)
	}
	job := "fj-b11-" + uuid.NewString()[:8]
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM agent_command_queue WHERE agent_id = $1`, agent)
		_, _ = pool.Exec(context.Background(), `DELETE FROM forensics_jobs WHERE id = $1`, job)
		_, _ = pool.Exec(context.Background(), `DELETE FROM agents WHERE id = $1::uuid`, agent)
	})
	if _, err := pool.Exec(ctx, `INSERT INTO forensics_jobs (id, agent_id, type, status) VALUES ($1, $2, 'process_list', 'pending')`, job, agent); err != nil {
		t.Fatal(err)
	}
	q := NewDBCommandQueue(pool, 0)
	payload := []byte(`{"type":"forensics_job","job_id":"` + job + `","artifact_type":"process_list"}`)
	if err := q.Enqueue(agent, &Command{ID: job, Type: "forensics_job", Payload: payload, IssuedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	cmds, err := q.Claim(ctx, agent)
	if err != nil || len(cmds) != 1 {
		t.Fatalf("Claim = %v, %v", cmds, err)
	}
	cmds[0].leaseToken = "not-mine" // 借りが別の者に移った
	s := &Server{pool: pool, commander: &claimedQueue{DBCommandQueue: q, cmds: cmds}}
	var sent []string
	if err := s.deliverCommands(ctx, sendAll(&sent), agent); err != nil {
		t.Fatal(err)
	}
	var st string
	if err := pool.QueryRow(ctx, `SELECT status FROM forensics_jobs WHERE id = $1`, job).Scan(&st); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 0 || st != "pending" {
		t.Fatalf("sent=%v status=%s、want 送らず pending のまま", sent, st)
	}
}

// claimedQueue は借りた結果を固定して返す（借りが移った形を作るため）。
type claimedQueue struct {
	*DBCommandQueue
	cmds []*Command
}

func (c *claimedQueue) Claim(context.Context, string) ([]*Command, error) { return c.cmds, nil }

// Send が失敗したフォレンジックのジョブは pending に戻り、次の接続で送られる
// （running のまま戻すと「待っていないジョブ」として捨てられる。Codex の指摘）。
func TestForensicsJobIsRetriedAfterASendFailure(t *testing.T) {
	pool := commandQueueTestPool(t)
	ctx := context.Background()
	var agent string
	if err := pool.QueryRow(ctx, `INSERT INTO agents (hostname, os_type, status, last_seen, enrolled_at)
		 VALUES ($1, 'linux', 'online', NOW(), NOW()) RETURNING id::text`, "b11-fj2-"+uuid.NewString()[:8]).Scan(&agent); err != nil {
		t.Fatal(err)
	}
	job := "fj-b11r-" + uuid.NewString()[:8]
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM agent_command_queue WHERE agent_id = $1`, agent)
		_, _ = pool.Exec(context.Background(), `DELETE FROM forensics_jobs WHERE id = $1`, job)
		_, _ = pool.Exec(context.Background(), `DELETE FROM agents WHERE id = $1::uuid`, agent)
	})
	if _, err := pool.Exec(ctx, `INSERT INTO forensics_jobs (id, agent_id, type, status) VALUES ($1, $2, 'process_list', 'pending')`, job, agent); err != nil {
		t.Fatal(err)
	}
	q := NewDBCommandQueue(pool, 0)
	payload := []byte(`{"type":"forensics_job","job_id":"` + job + `","artifact_type":"process_list"}`)
	if err := q.Enqueue(agent, &Command{ID: job, Type: "forensics_job", Payload: payload, IssuedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	s := &Server{pool: pool, commander: q}
	if err := s.deliverCommands(ctx, func(*v1.ServerCommand) error { return errors.New("transport is closing") }, agent); err == nil {
		t.Fatal("Send の失敗が返りません")
	}
	var sent []string
	if err := s.deliverCommands(ctx, sendAll(&sent), agent); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 1 || sent[0] != job {
		t.Fatalf("次の接続で送ったもの = %v、want [%s]（ジョブが捨てられています）", sent, job)
	}
}
