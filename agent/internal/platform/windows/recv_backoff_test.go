package windows

import (
	"context"
	"errors"
	"testing"
	"time"
)

func fakeBackoff() (*recvBackoff, *[]time.Duration, *time.Time) {
	b := newRecvBackoff("test")
	var waits []time.Duration
	clock := time.Unix(1_800_000_000, 0)
	b.now = func() time.Time { return clock }
	b.sleep = func(ctx context.Context, d time.Duration) bool {
		waits = append(waits, d)
		clock = clock.Add(d)
		return ctx.Err() == nil
	}
	return b, &waits, &clock
}

// 失敗が続いても、必ず待つ。**待たずに戻る経路があると 1 コアを使い切る。**
func TestEveryFailureWaits(t *testing.T) {
	b, waits, _ := fakeBackoff()
	for range 1000 {
		b.failed(context.Background(), errors.New("WSAEINVAL"))
	}
	if len(*waits) != 1000 {
		t.Fatalf("1000 回の失敗で %d 回しか待っていません", len(*waits))
	}
	var total time.Duration
	for _, w := range *waits {
		if w <= 0 {
			t.Fatalf("待ち時間 %v。待たずに次の受信に進んでいます", w)
		}
		total += w
	}
	// 1000 回で 1 時間以上 —— 1 秒に数回しか受信を試みない。
	if total < time.Hour {
		t.Fatalf("1000 回の失敗の待ちが合計 %v。間隔が短すぎて空回りと変わりません", total)
	}
}

func TestWaitGrowsToCapAndResetsOnSuccess(t *testing.T) {
	b, waits, _ := fakeBackoff()
	for range 10 {
		b.failed(context.Background(), errors.New("x"))
	}
	w := *waits
	if w[0] != b.minWait || w[1] != 2*b.minWait {
		t.Fatalf("初めの待ちが %v, %v。倍々に延びていません", w[0], w[1])
	}
	if w[len(w)-1] != b.maxWait {
		t.Fatalf("10 回目の待ちが %v、want 上限 %v", w[len(w)-1], b.maxWait)
	}
	b.ok()
	b.failed(context.Background(), errors.New("x"))
	if got := (*waits)[len(*waits)-1]; got != b.minWait {
		t.Fatalf("回復後の最初の待ちが %v、want %v（成功で戻っていません）", got, b.minWait)
	}
}

// ctx が終わったら false —— 呼び出し側はそれでループを抜ける。
func TestCancelledContextStopsTheLoop(t *testing.T) {
	b := newRecvBackoff("test")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if b.failed(ctx, errors.New("x")) {
		t.Fatal("終わった ctx で true を返しました。受信ループが止まりません")
	}
}
