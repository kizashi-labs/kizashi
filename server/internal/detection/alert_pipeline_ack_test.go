package detection

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/metrics"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go/jetstream"
	dto "github.com/prometheus/client_model/go"
)

// ─── alert-pipeline の ack（2026-12-18 見直し A5） ───────────────────────
//
// 以前は handleEvent の後に必ず Ack していた。DB の一時障害や停止時に作れなかった
// アラートは再配信されずに消え、しかも INSERT の前に取った畳みの鍵が残るので、
// 同じ一致はその後 5 分間すべて畳まれていた。ここではその 3 つ —— 一時失敗で
// Nak されること・鍵が戻ること・成功で Ack されること —— を DB 無しで確かめる。

// fakeSettler は jetstream.Msg のうち settleJetStreamMsg が使う部分を記録する。
type fakeSettler struct {
	delivered uint64
	acked     int
	termed    int
	naks      []time.Duration
	failWith  error
}

func (f *fakeSettler) Ack() error { f.acked++; return f.failWith }
func (f *fakeSettler) Term() error {
	f.termed++
	return f.failWith
}
func (f *fakeSettler) NakWithDelay(d time.Duration) error {
	f.naks = append(f.naks, d)
	return f.failWith
}
func (f *fakeSettler) Metadata() (*jetstream.MsgMetadata, error) {
	return &jetstream.MsgMetadata{NumDelivered: f.delivered}, nil
}

func metricValueOf(t *testing.T, outcome string) float64 {
	t.Helper()
	var out dto.Metric
	if err := metrics.AlertPipelineMessages.WithLabelValues(outcome).Write(&out); err != nil {
		t.Fatal(err)
	}
	return out.GetCounter().GetValue()
}

func TestSettleAcksOnlyWhatWasProcessed(t *testing.T) {
	cases := []struct {
		name      string
		outcome   eventOutcome
		delivered uint64
		wantLabel string
		wantAck   int
		wantTerm  int
		wantNak   []time.Duration
	}{
		{"成功は Ack", outcomeOK, 1, "ack", 1, 0, nil},
		{"恒久失敗は Term（送り直しても同じ）", outcomeDrop, 1, "term", 0, 1, nil},
		{"一時失敗の 1 回目は 15 秒後に送り直させる", outcomeRetry, 1, "nak", 0, 0, []time.Duration{15 * time.Second}},
		{"一時失敗の 2 回目は 60 秒後", outcomeRetry, 2, "nak", 0, 0, []time.Duration{60 * time.Second}},
		{"最後の配信での一時失敗は打ち切りとして数える", outcomeRetry, alertPipelineMaxDeliver, "exhausted", 0, 1, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := &fakeSettler{delivered: tc.delivered}
			before := metricValueOf(t, tc.wantLabel)
			if got := settleJetStreamMsg(m, tc.outcome); got != tc.wantLabel {
				t.Errorf("label = %q, want %q", got, tc.wantLabel)
			}
			if m.acked != tc.wantAck || m.termed != tc.wantTerm || fmt.Sprint(m.naks) != fmt.Sprint(tc.wantNak) {
				t.Errorf("ack=%d term=%d nak=%v, want ack=%d term=%d nak=%v",
					m.acked, m.termed, m.naks, tc.wantAck, tc.wantTerm, tc.wantNak)
			}
			if got := metricValueOf(t, tc.wantLabel); got != before+1 {
				t.Errorf("edr_alert_pipeline_messages_total{outcome=%q} が増えていない (%v → %v)", tc.wantLabel, before, got)
			}
		})
	}
}

func TestSettleCountsWhenJetStreamDoesNotHear(t *testing.T) {
	m := &fakeSettler{delivered: 1, failWith: errors.New("nats: connection closed")}
	if got := settleJetStreamMsg(m, outcomeOK); got != "settle_failed" {
		t.Errorf("label = %q, want settle_failed", got)
	}
}

func TestInsertOutcomeClassifiesTransientAndPermanent(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want eventOutcome
	}{
		{"作れた", nil, outcomeOK},
		{"抑制は失敗ではない", errAlertSuppressed, outcomeOK},
		{"停止で ctx が切れた", fmt.Errorf("query: %w", context.Canceled), outcomeRetry},
		{"DB に繋がらない", errors.New("failed to connect to `host=db`: dial tcp: connection refused"), outcomeRetry},
		{"DB が落ちている最中（57P01）", &pgconn.PgError{Code: "57P01"}, outcomeRetry},
		{"uuid でない値（22P02）", fmt.Errorf("insert: %w", &pgconn.PgError{Code: "22P02"}), outcomeDrop},
		{"外部キー違反（23503）", &pgconn.PgError{Code: "23503"}, outcomeDrop},
		{"列が無い（42703）", &pgconn.PgError{Code: "42703"}, outcomeDrop},
	}
	for _, tc := range cases {
		if got := insertOutcome(tc.err); got != tc.want {
			t.Errorf("%s: insertOutcome = %v, want %v", tc.name, got, tc.want)
		}
	}
	if outcomeOK.worse(outcomeRetry) != outcomeRetry || outcomeRetry.worse(outcomeDrop) != outcomeRetry ||
		outcomeOK.worse(outcomeDrop) != outcomeDrop {
		t.Error("1 つでも一時失敗なら再配信させる（重い方を取る）こと")
	}
}

// 停止時（SIGTERM で ctx が切れた）に一致したイベントは、Nak されて鍵が戻ること。
//
// pgxpool.New は接続を遅延するので DB は要らない。切れた ctx で INSERT が
// `context canceled` で落ちる —— 停止時に起きていたことそのもの。
func TestShutdownDuringInsertNaksAndReleasesTheDedupKey(t *testing.T) {
	pool, err := pgxpool.New(context.Background(), "postgres://u:p@127.0.0.1:1/none?connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	p := NewAlertPipeline(pool, nil)
	if err := p.sigma.LoadRule(pipelineEncodedPSRule); err != nil {
		t.Fatal(err)
	}
	const agent = "11111111-2222-3333-4444-555555555555"
	ev := wireEnvelope(t, agent, "", time.Now(), processData(5300, 900,
		`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "powershell -enc pipeline-e2e-marker"))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	outcome := p.handleEvent(ctx, "events."+agent+".process", ev)
	if outcome != outcomeRetry {
		t.Fatalf("handleEvent = %v, want outcomeRetry —— 作れなかったアラートが Ack されて消える", outcome)
	}
	m := &fakeSettler{delivered: 1}
	if got := settleJetStreamMsg(m, outcome); got != "nak" || m.acked != 0 {
		t.Errorf("label = %q ack=%d, want nak / ack=0", got, m.acked)
	}

	// 鍵が戻っていること。残っていると、再配信されても 5 分間は畳まれる。
	key := sigmaDedupKey(agent, SigmaMatch{RuleTitle: "Pipeline E2E Encoded PowerShell"})
	p.dedupMu.Lock()
	_, held := p.dedupCache[key]
	n := len(p.dedupCache)
	p.dedupMu.Unlock()
	if held || n != 0 {
		t.Errorf("INSERT に失敗したのに畳みの鍵が残っている（%d 件）—— 再配信も後続の一致も 5 分間すべて畳まれる", n)
	}
}

// 読めないイベントは送り直しても読めない。Term で打ち切ること。
func TestUnparseableEventIsTerminated(t *testing.T) {
	p := NewAlertPipeline(nil, nil)
	if got := p.handleEvent(context.Background(), "events.x.process", []byte("{not json")); got != outcomeDrop {
		t.Errorf("handleEvent = %v, want outcomeDrop", got)
	}
}

// 一致の無いイベントは DB に触れずに成功（Ack）になること。
func TestEventWithoutMatchesIsAcked(t *testing.T) {
	p := NewAlertPipeline(nil, nil)
	ev := wireEnvelope(t, "a1", "", time.Now(), processData(1, 0, `C:\Windows\notepad.exe`, "notepad"))
	if got := p.handleEvent(context.Background(), "events.a1.process", ev); got != outcomeOK {
		t.Errorf("handleEvent = %v, want outcomeOK", got)
	}
}

// consumer の設定は server-detect と同じ形（並列数×3・60 秒）であること。
func TestAlertPipelineConsumerPacesWithItsWorkers(t *testing.T) {
	c := alertPipelineConsumerConfig()
	if c.MaxAckPending != alertPipelineConcurrency*3 {
		t.Errorf("MaxAckPending = %d, want %d —— 既定の 1000 に戻ると先配りが AckWait を使い切り再配信の嵐になる",
			c.MaxAckPending, alertPipelineConcurrency*3)
	}
	if c.AckWait != 60*time.Second {
		t.Errorf("AckWait = %v, want 60s", c.AckWait)
	}
	if c.MaxDeliver != alertPipelineMaxDeliver || c.Durable != AlertPipelineConsumerName ||
		c.AckPolicy != jetstream.AckExplicitPolicy || c.DeliverPolicy != jetstream.DeliverNewPolicy {
		t.Errorf("consumer の設定が変わっている: %+v", c)
	}
	// 先配りの末尾の待ち（並列数あたりの件数 × 1 件の処理時間）が AckWait に収まる
	// ことの目安。1 件 1 秒でも 3 秒で、60 秒の 1/20。
	if perWorker := c.MaxAckPending / alertPipelineConcurrency; perWorker > 5 {
		t.Errorf("1 並列あたり %d 件を先配りしている", perWorker)
	}
}
