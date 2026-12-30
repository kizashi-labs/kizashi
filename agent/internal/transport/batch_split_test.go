package transport

import (
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	v1 "github.com/edr-platform/proto/agent/v1"

	"github.com/edr-platform/agent/internal/telemetryloss"
)

func bigEvent(id string, n int) *v1.Event {
	return &v1.Event{
		Id:   id,
		Type: v1.EventType_EVENT_TYPE_PROCESS,
		Payload: &v1.Event_Process{Process: &v1.ProcessEvent{
			CommandLine: strings.Repeat("a", n),
		}},
	}
}

// 上限を超えるバッチは上限以下に割られ、イベントは 1 件も欠けず順番も保つこと。
// ack は先頭の通だけに残ること（重ねて送るとサーバが同じ結果を 2 度畳む）。
func TestSplitBatchBySizeKeepsEveryEventUnderTheCap(t *testing.T) {
	const max = 64 << 10
	b := &v1.EventBatch{AgentId: "a", SequenceId: 7, Platform: v1.Platform_PLATFORM_WINDOWS,
		Acks: []*v1.CommandAck{{CommandId: "c1"}}}
	for i := 0; i < 40; i++ {
		b.Events = append(b.Events, bigEvent(string(rune('A'+i)), 5000))
	}
	if proto.Size(b) <= max {
		t.Fatalf("試験の材料が上限を超えていません（%d バイト）", proto.Size(b))
	}

	parts := splitBatchBySize(b, max)
	if len(parts) < 2 {
		t.Fatalf("割られていません: %d 通", len(parts))
	}
	var ids []string
	acks := 0
	for i, p := range parts {
		if sz := proto.Size(p); sz > max {
			t.Errorf("%d 通目が %d バイトで上限 %d を超えています", i, sz, max)
		}
		if p.AgentId != "a" || p.SequenceId != 7 || p.Platform != v1.Platform_PLATFORM_WINDOWS {
			t.Errorf("%d 通目の見出しが写っていません: %+v", i, p)
		}
		acks += len(p.Acks)
		if i > 0 && len(p.Acks) > 0 {
			t.Errorf("%d 通目に ack が載っています（先頭だけのはず）", i)
		}
		for _, e := range p.Events {
			ids = append(ids, e.Id)
		}
	}
	if acks != 1 {
		t.Errorf("ack の総数 = %d, want 1", acks)
	}
	if len(ids) != 40 {
		t.Fatalf("イベントの総数 = %d, want 40", len(ids))
	}
	for i, id := range ids {
		if id != string(rune('A'+i)) {
			t.Fatalf("順番が崩れています: %d 番目が %q", i, id)
		}
	}
}

// 上限以下なら同じ通をそのまま返すこと（割らない）。
func TestSplitBatchBySizeLeavesSmallBatchesAlone(t *testing.T) {
	b := &v1.EventBatch{AgentId: "a", Events: []*v1.Event{bigEvent("x", 10)}}
	parts := splitBatchBySize(b, maxBatchBytes)
	if len(parts) != 1 || parts[0] != b {
		t.Fatalf("小さい通を作り替えました: %v", parts)
	}
}

// 1 件で上限を超えるイベントは捨てて数え、ack だけは送ること。
func TestSplitBatchBySizeDropsAndCountsAnUnsplittableEvent(t *testing.T) {
	before := telemetryloss.Snapshot()[telemetryloss.SendFailedEvents]
	b := &v1.EventBatch{AgentId: "a",
		Events: []*v1.Event{bigEvent("huge", 2000)},
		Acks:   []*v1.CommandAck{{CommandId: "c1"}}}
	parts := splitBatchBySize(b, 1000)
	if len(parts) != 1 || len(parts[0].Events) != 0 || len(parts[0].Acks) != 1 {
		t.Fatalf("ack だけの通になっていません: %v", parts)
	}
	if got := telemetryloss.Snapshot()[telemetryloss.SendFailedEvents] - before; got != 1 {
		t.Errorf("捨てたイベントの数え = %d, want 1", got)
	}

	// ack も無ければ何も送らない。
	b2 := &v1.EventBatch{AgentId: "a", Events: []*v1.Event{bigEvent("huge2", 2000)}}
	if parts := splitBatchBySize(b2, 1000); len(parts) != 0 {
		t.Errorf("送れない通を返しました: %v", parts)
	}
}

// 1 件が ack と一緒だと上限を超えるが単独なら収まるときは、捨てずに ack と
// 分けて 2 通にすること。
func TestSplitBatchBySizeSeparatesAcksBeforeDropping(t *testing.T) {
	before := telemetryloss.Snapshot()[telemetryloss.SendFailedEvents]
	ev := bigEvent("fits-alone", 800)
	b := &v1.EventBatch{AgentId: "a", Events: []*v1.Event{ev},
		Acks: []*v1.CommandAck{{CommandId: "c1", Result: make([]byte, 400)}}}
	const max = 1000
	if proto.Size(b) <= max || proto.Size(&v1.EventBatch{AgentId: "a", Events: b.Events}) > max {
		t.Fatalf("試験の材料が想定の大きさではありません: 全体 %d / イベント単独 %d",
			proto.Size(b), proto.Size(&v1.EventBatch{AgentId: "a", Events: b.Events}))
	}
	parts := splitBatchBySize(b, max)
	if len(parts) != 2 || len(parts[0].Acks) != 1 || len(parts[0].Events) != 0 ||
		len(parts[1].Events) != 1 || len(parts[1].Acks) != 0 {
		t.Fatalf("ack と単独のイベントの 2 通になっていません: %v", parts)
	}
	if got := telemetryloss.Snapshot()[telemetryloss.SendFailedEvents] - before; got != 0 {
		t.Errorf("送れるイベントを捨てて数えました: %d", got)
	}
}
