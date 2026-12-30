package telemetryloss

import "testing"

func TestHeaderOmitsZerosAndSorts(t *testing.T) {
	resetForTest()
	t.Cleanup(resetForTest)
	if got := Header(); got != "" {
		t.Fatalf("何も起きていないのにヘッダ = %q", got)
	}
	Add(SpoolEvictedBatches, 3)
	Add(SendFailedEvents, 0)
	Add("typo_reason", 9) // 知らない理由は捨てる
	RegisterSource(ETWEventsLost, func() uint64 { return 12 })
	RegisterSource(FileQueueFull, func() uint64 { return 0 })
	RegisterSource("unknown_source", func() uint64 { return 5 })

	want := "etw_events_lost=12,spool_evicted_batches=3"
	if got := Header(); got != want {
		t.Errorf("Header() = %q, want %q", got, want)
	}
	snap := Snapshot()
	if snap[SendFailedEvents] != 0 || snap[FileQueueFull] != 0 {
		t.Errorf("0 の理由が 0 でありません: %v", snap)
	}
	if _, ok := snap["typo_reason"]; ok {
		t.Error("知らない理由を数えました")
	}
}

// 登録した経路と Add の分は足し合わされること（ETW は止めたセッションの分を
// Add で、動いているセッションの分を経路で持つ）。
func TestSnapshotAddsSourceAndCounter(t *testing.T) {
	resetForTest()
	t.Cleanup(resetForTest)
	Add(ETWEventsLost, 4)
	RegisterSource(ETWEventsLost, func() uint64 { return 6 })
	if got := Snapshot()[ETWEventsLost]; got != 10 {
		t.Errorf("etw_events_lost = %d, want 10", got)
	}
}
