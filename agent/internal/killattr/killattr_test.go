package killattr

import (
	"context"
	"testing"
	"time"
)

func TestRecordThenLookup(t *testing.T) {
	t.Cleanup(reset)
	Record(100, Killer{PID: 7, Image: `C:\Windows\System32\taskkill.exe`})
	k, ok := Lookup(100)
	if !ok || k.PID != 7 {
		t.Fatalf("Lookup(100) = %+v, %v; want killer pid 7", k, ok)
	}
	if _, ok := Lookup(101); ok {
		t.Error("記録していない PID に殺した者がいることになっています")
	}
}

// 記録が遅れて届いても拾えること。wdrevive は待機ハンドルで死を知るので、
// ETW の配送より先に問い合わせる。
func TestAwaitPicksUpLateRecord(t *testing.T) {
	t.Cleanup(reset)
	SetActive(true)
	go func() {
		time.Sleep(100 * time.Millisecond)
		Record(200, Killer{PID: 9})
	}()
	k, ok := Await(context.Background(), 200, 2*time.Second)
	if !ok || k.PID != 9 {
		t.Fatalf("遅れて届いた記録を拾えていません: %+v, %v", k, ok)
	}
}

// センサが動いていないなら待たない。待つと、何も来ないのに復帰が遅れる。
func TestAwaitDoesNotWaitWithoutSensor(t *testing.T) {
	t.Cleanup(reset)
	start := time.Now()
	if _, ok := Await(context.Background(), 300, 2*time.Second); ok {
		t.Error("記録が無いのに見つかったことになっています")
	}
	if d := time.Since(start); d > 200*time.Millisecond {
		t.Errorf("センサが無いのに %v 待ちました", d)
	}
}

// 上限を超えても膨らまない。
func TestBounded(t *testing.T) {
	t.Cleanup(reset)
	for i := uint32(1); i <= maxEntries+50; i++ {
		Record(i, Killer{PID: 1, At: time.Now().Add(time.Duration(i) * time.Millisecond)})
	}
	mu.Lock()
	n := len(entries)
	mu.Unlock()
	if n > maxEntries {
		t.Errorf("記録が %d 件に膨らんでいます（上限 %d）", n, maxEntries)
	}
	// 新しい方が残っていること。
	if _, ok := Lookup(maxEntries + 50); !ok {
		t.Error("最新の記録が捨てられています")
	}
}
