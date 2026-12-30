package ingestion

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"google.golang.org/grpc/metadata"

	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/srcscan"
)

func droppedCounter(t *testing.T, reason string) float64 {
	t.Helper()
	var m dto.Metric
	if err := metrics.AgentEventsDropped.WithLabelValues(reason).Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetCounter().GetValue()
}

func TestEventsDroppedFromMD(t *testing.T) {
	got, err := eventsDroppedFromMD(metadata.Pairs(mdEventsDropped, "etw_events_lost=12,spool_evicted_batches=3"))
	if err != nil {
		t.Fatal(err)
	}
	if got["etw_events_lost"] != 12 || got["spool_evicted_batches"] != 3 || len(got) != 2 {
		t.Errorf("読めた値 = %v", got)
	}

	// 無ければ (nil, nil)。欠落 0 か古い agent。
	if got, err := eventsDroppedFromMD(metadata.MD{}); got != nil || err != nil {
		t.Errorf("ヘッダ無し = (%v, %v), want (nil, nil)", got, err)
	}

	// 知らない理由・壊れた値は誤りにするが、読めた分は返す。
	// **知らない名前をラベルにしない**（系列を外から増やせる）。
	got, err = eventsDroppedFromMD(metadata.Pairs(mdEventsDropped, "made_up=5,file_queue_full=x,send_failed_events=2"))
	if err == nil {
		t.Error("読めない項目があるのに誤りを返しませんでした")
	}
	if len(got) != 1 || got["send_failed_events"] != 2 {
		t.Errorf("読めた分 = %v, want send_failed_events=2 だけ", got)
	}
}

// Linux の eBPF のリングバッファの満杯（見直し B14）を受けること。agent の
// telemetryloss.EBPFRingbufFull と同じ綴り（下の TestEventsDroppedWireNamesMatchTheAgent
// は「サーバの名前が agent にもある」向きしか見ないので、ここで受ける側を固定する）。
func TestEventsDroppedAcceptsEBPFRingbufFull(t *testing.T) {
	got, err := eventsDroppedFromMD(metadata.Pairs(mdEventsDropped, "ebpf_ringbuf_full=42,file_queue_full=1"))
	if err != nil {
		t.Fatal(err)
	}
	if got["ebpf_ringbuf_full"] != 42 || got["file_queue_full"] != 1 {
		t.Errorf("読めた値 = %v", got)
	}
	if reasonLabel("ebpf_ringbuf_full") != "ebpf_ringbuf_full" {
		t.Error("ebpf_ringbuf_full が other に丸められています")
	}
	got, err = eventsDroppedFromMD(metadata.Pairs(mdEventsDropped, "ebpf_record_malformed=5"))
	if err != nil || got["ebpf_record_malformed"] != 5 {
		t.Errorf("ebpf_record_malformed = (%v, %v)", got, err)
	}
}

// 差分の取り方: 初回は基準にするだけ、増えた分を足す、agent の再起動
// （累計が小さくなる）は新しい累計をそのまま差分にする。
func TestFleetLossTrackerDeltas(t *testing.T) {
	tr := newFleetLossTracker(nil)
	const id = "11111111-1111-1111-1111-111111111111"
	before := droppedCounter(t, "etw_events_lost")

	// 1. 初回は数えない（ingestion の再起動で過去の欠落を数え直さない）。
	if d := tr.observe(context.Background(), id, map[string]uint64{"etw_events_lost": 100}, 0); d != nil {
		t.Errorf("初回の差分 = %v, want なし", d)
	}
	// 2. 増えた分だけ。
	if d := tr.observe(context.Background(), id, map[string]uint64{"etw_events_lost": 130}, 0); d["etw_events_lost"] != 30 {
		t.Errorf("増分 = %v, want 30", d)
	}
	// 3. 変わらなければ何も足さない。
	if d := tr.observe(context.Background(), id, map[string]uint64{"etw_events_lost": 130}, 0); d != nil {
		t.Errorf("変わらないのに差分 = %v", d)
	}
	// 4. agent の再起動で 0 に戻ってヘッダが無くなった回、その後 5 件。
	if d := tr.observe(context.Background(), id, nil, 0); d != nil {
		t.Errorf("再起動直後に差分 = %v", d)
	}
	if d := tr.observe(context.Background(), id, map[string]uint64{"etw_events_lost": 5}, 0); d["etw_events_lost"] != 5 {
		t.Errorf("再起動後の差分 = %v, want 5", d)
	}
	// 5. 再起動をヘッダ無しの回を挟まずに見た（累計が前回より小さい）。
	if d := tr.observe(context.Background(), id, map[string]uint64{"etw_events_lost": 2}, 0); d["etw_events_lost"] != 2 {
		t.Errorf("累計が減った回の差分 = %v, want 2", d)
	}

	if got := droppedCounter(t, "etw_events_lost") - before; got != 37 {
		t.Errorf("edr_agent_events_dropped_total{reason=etw_events_lost} の増分 = %v, want 37", got)
	}
}

// 退避中の件数の最大は、直近 10 分の報告だけから取る。
func TestFleetLossTrackerBufferedMax(t *testing.T) {
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	tr := newFleetLossTracker(nil)
	tr.now = func() time.Time { return now }

	tr.observe(context.Background(), "a", nil, 500)
	tr.observe(context.Background(), "b", nil, 20)
	var m dto.Metric
	_ = metrics.AgentEventsBufferedMax.Write(&m)
	if got := m.GetGauge().GetValue(); got != 500 {
		t.Errorf("最大 = %v, want 500", got)
	}

	// a が止まって 11 分。b の報告で a の古い値は外れる。
	now = now.Add(11 * time.Minute)
	tr.observe(context.Background(), "b", nil, 30)
	_ = metrics.AgentEventsBufferedMax.Write(&m)
	if got := m.GetGauge().GetValue(); got != 30 {
		t.Errorf("止まった端末の値が残っています: 最大 = %v, want 30", got)
	}

	// 最後の端末も止まり、ハートビートが 1 つも来なくなった。見回りだけで
	// 0 に戻ること（observe の中だけで外すと 30 のまま残る）。
	now = now.Add(11 * time.Minute)
	tr.refreshBuffered()
	_ = metrics.AgentEventsBufferedMax.Write(&m)
	if got := m.GetGauge().GetValue(); got != 0 {
		t.Errorf("ハートビートが止んだのに最大が %v のままです, want 0", got)
	}
}

// 端末とサーバで、メタデータの名前と理由の名前が揃っていること。
// 片側だけ変えると、全端末の欠落が「読めない項目」になって数えられなくなる。
func TestEventsDroppedWireNamesMatchTheAgent(t *testing.T) {
	read := func(path string) string {
		t.Helper()
		code, err := srcscan.ReadCode(path)
		if err != nil {
			t.Fatalf("%s を読めません: %v", path, err)
		}
		return code
	}
	const agentRoot = "../../../agent/"
	grpcAgent := read(agentRoot + "internal/transport/grpc_client.go")
	loss := read(agentRoot + "internal/telemetryloss/loss.go")

	if !strings.Contains(grpcAgent, `"`+mdEventsDropped+`"`) {
		t.Errorf("端末の gRPC 送信（grpc_client.go）が %q を載せていません", mdEventsDropped)
	}
	for reason := range droppedReasons {
		if !strings.Contains(loss, `"`+reason+`"`) {
			t.Errorf("端末の telemetryloss に理由 %q がありません（サーバだけが受けています）", reason)
		}
	}
}

// 許可した理由の系列が、欠落が 1 件も無いうちから 0 で在ること。
// 無いと最初の欠落で系列が正の値で生まれ、increase() がそれを見ない。
func TestEventsDroppedSeriesExistBeforeTheFirstLoss(t *testing.T) {
	ch := make(chan prometheus.Metric, 64)
	metrics.AgentEventsDropped.Collect(ch)
	close(ch)
	seen := map[string]bool{}
	for m := range ch {
		var d dto.Metric
		if err := m.Write(&d); err != nil {
			t.Fatal(err)
		}
		for _, lp := range d.GetLabel() {
			if lp.GetName() == "reason" {
				seen[lp.GetValue()] = true
			}
		}
	}
	for reason := range droppedReasons {
		if !seen[reason] {
			t.Errorf("reason=%q の系列が起動時に在りません", reason)
		}
	}
}

// sharedBaseline は DB の agents.events_dropped の代わり（台をまたいで 1 つ）。
type sharedBaseline struct {
	mu   sync.Mutex
	rows map[string]map[string]uint64
}

func (b *sharedBaseline) SwapEventsDropped(_ context.Context, id string, cur map[string]uint64) (map[string]uint64, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	prev, seen := b.rows[id]
	next := map[string]uint64{}
	for k, v := range cur {
		next[k] = v
	}
	b.rows[id] = next
	return prev, seen, nil
}

func (b *sharedBaseline) ZeroEventsDropped(_ context.Context, id string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.rows[id] = map[string]uint64{}
	return nil
}

// 欠落 0 の端末（ヘッダが載らない）も基準を持つこと。初めての欠落を数え、
// 再起動で 0 に戻った後の欠落も全部数える（Codex の指摘）。
func TestFleetLossTrackerKeepsZeroBaselines(t *testing.T) {
	for _, tr := range []*fleetLossTracker{
		newFleetLossTracker(nil),
		newFleetLossTracker(&sharedBaseline{rows: map[string]map[string]uint64{}}),
	} {
		ctx := context.Background()
		id := "agent-zero"
		tr.observe(ctx, id, nil, 0) // 欠落 0 のハートビート
		if d := tr.observe(ctx, id, map[string]uint64{"etw_events_lost": 7}, 0); d["etw_events_lost"] != 7 {
			t.Fatalf("初めての欠落を数えていません: %v, want 7", d)
		}
		if d := tr.observe(ctx, id, map[string]uint64{"etw_events_lost": 130}, 0); d["etw_events_lost"] != 123 {
			t.Fatalf("%v, want 123", d)
		}
		tr.observe(ctx, id, nil, 0) // 再起動して 0 に戻った
		if d := tr.observe(ctx, id, map[string]uint64{"etw_events_lost": 150}, 0); d["etw_events_lost"] != 150 {
			t.Fatalf("再起動後の欠落を差でしか数えていません: %v, want 150", d)
		}
	}
}

// ingestion が 2 台のとき、端末が別の台へ繋ぎ直しても同じ欠落を数え直さないこと
// （Codex の指摘。台ごとのメモリに基準を持つと 10 を 2 回数えた）。
func TestFleetLossTrackerDoesNotRecountAcrossReplicas(t *testing.T) {
	base := &sharedBaseline{rows: map[string]map[string]uint64{}}
	a, b := newFleetLossTracker(base), newFleetLossTracker(base)
	ctx := context.Background()
	id := "agent-replicas"

	a.observe(ctx, id, map[string]uint64{"etw_events_lost": 1}, 0) // 基準
	if d := a.observe(ctx, id, map[string]uint64{"etw_events_lost": 11}, 0); d["etw_events_lost"] != 10 {
		t.Fatalf("台 A: %v, want 10", d)
	}
	// 同じ累計のまま台 B へ繋ぎ直した。
	if d := b.observe(ctx, id, map[string]uint64{"etw_events_lost": 11}, 0); d != nil {
		t.Fatalf("台 B が既に数えた欠落を数え直しました: %v", d)
	}
	if d := b.observe(ctx, id, map[string]uint64{"etw_events_lost": 14}, 0); d["etw_events_lost"] != 3 {
		t.Fatalf("台 B: %v, want 3", d)
	}
}
