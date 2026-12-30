//go:build windows

// ネットワークテレメトリの背圧テスト。
// 送信キューが詰まったときに、イベントを黙って捨てないことを検証する。
package windows

import (
	"context"
	"testing"
	"time"

	"github.com/edr-platform/agent/internal/collector"
)

// The polling path must wait for the consumer rather than discard the event:
// dropping here was total under load, not partial.
func TestSendNetEvent_WaitsForConsumerInsteadOfDropping(t *testing.T) {
	out := make(chan collector.NetworkEvent) // unbuffered: send blocks until read
	done := make(chan bool, 1)

	go func() { done <- sendNetEvent(t.Context(), out, collector.NetworkEvent{DstIP: "10.0.0.1"}) }()

	select {
	case <-done:
		t.Fatal("消費される前に返った: イベントが破棄されている")
	case <-time.After(200 * time.Millisecond):
		// Still waiting, as intended.
	}

	evt := <-out
	if evt.DstIP != "10.0.0.1" {
		t.Errorf("イベントが変化した: %+v", evt)
	}
	if !<-done {
		t.Error("消費されたのに false を返した")
	}
}

// Backpressure must never outlast shutdown.
func TestSendNetEvent_ReturnsFalseOnContextCancel(t *testing.T) {
	out := make(chan collector.NetworkEvent) // no reader
	ctx, cancel := context.WithCancel(context.Background())

	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	if sendNetEvent(ctx, out, collector.NetworkEvent{}) {
		t.Error("ctx キャンセル時に true を返した")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("ctx キャンセルで速やかに戻っていない: %v", elapsed)
	}
}

// The ETW path still drops (it must not stall the trace callback), but the loss
// has to be counted so it is not invisible.
func TestRecordNetDrop_CountsEveryDrop(t *testing.T) {
	before := netEventsDropped.Load()

	for range 5 {
		recordNetDrop("test")
	}

	if got := netEventsDropped.Load() - before; got != 5 {
		t.Errorf("ドロップ数 = %d, want 5", got)
	}
}
