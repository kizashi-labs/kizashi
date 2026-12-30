package store_test

import (
	"context"
	"testing"

	"github.com/edr-platform/server/internal/store"
)

// 欠落の累計の基準（migration 595）を 1 文で読み替えること。ingestion が
// 複数台でも、どの台が受けても直前の値が返る。
func TestSwapEventsDropped(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentStore(db)
	ctx := context.Background()

	id := uuidNewStr()
	if err := s.UpdateLastSeen(ctx, id, "cov-events-dropped", []string{"10.0.0.9"}, "1.4.59", "Windows", "windows"); err != nil {
		t.Fatalf("UpdateLastSeen: %v", err)
	}
	t.Cleanup(func() { _ = s.DeleteAgent(ctx, id) })

	prev, seen, err := s.SwapEventsDropped(ctx, id, map[string]uint64{"etw_events_lost": 10})
	if err != nil || seen || prev != nil {
		t.Fatalf("初回は基準が無いはず: prev=%v seen=%v err=%v", prev, seen, err)
	}
	prev, seen, err = s.SwapEventsDropped(ctx, id, map[string]uint64{"etw_events_lost": 12, "file_queue_full": 1})
	if err != nil || !seen || prev["etw_events_lost"] != 10 || len(prev) != 1 {
		t.Fatalf("2 回目は直前の値: prev=%v seen=%v err=%v", prev, seen, err)
	}
	prev, seen, err = s.SwapEventsDropped(ctx, id, nil)
	if err != nil || !seen || prev["etw_events_lost"] != 12 || prev["file_queue_full"] != 1 {
		t.Fatalf("3 回目は直前の値: prev=%v seen=%v err=%v", prev, seen, err)
	}
	prev, seen, err = s.SwapEventsDropped(ctx, id, map[string]uint64{"etw_events_lost": 1})
	if err != nil || !seen || len(prev) != 0 {
		t.Fatalf("nil を書いた後は空（欠落 0）: prev=%v seen=%v err=%v", prev, seen, err)
	}

	// 0 にした後は空が返る（基準として残る）。
	if err := s.ZeroEventsDropped(ctx, id); err != nil {
		t.Fatalf("ZeroEventsDropped: %v", err)
	}
	if err := s.ZeroEventsDropped(ctx, id); err != nil { // 既に 0（書かない）
		t.Fatalf("ZeroEventsDropped を 2 回: %v", err)
	}
	prev, seen, err = s.SwapEventsDropped(ctx, id, map[string]uint64{"etw_events_lost": 3})
	if err != nil || !seen || len(prev) != 0 {
		t.Fatalf("0 にした後: prev=%v seen=%v err=%v", prev, seen, err)
	}

	// 登録前の端末は基準も無い（エラーにしない）。
	prev, seen, err = s.SwapEventsDropped(ctx, uuidNewStr(), map[string]uint64{"etw_events_lost": 1})
	if err != nil || seen || prev != nil {
		t.Fatalf("行の無い端末: prev=%v seen=%v err=%v", prev, seen, err)
	}
}
