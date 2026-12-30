//go:build windows

package windows

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/edr-platform/agent/internal/collector"
)

// 検査の下ごしらえ: 空の棚・監視ルート無し・短い待ち時間。すべて元に戻す。
func setupDeferred(t *testing.T, window time.Duration) {
	t.Helper()
	savedW, savedP := fileActorRetryWindow, fileActorRetryPoll
	fileActorRetryWindow, fileActorRetryPoll = window, 5*time.Millisecond
	t.Cleanup(func() { fileActorRetryWindow, fileActorRetryPoll = savedW, savedP })

	fileActorMu.Lock()
	savedActors, savedRoots := fileActors, fileActorRoots
	fileActors = map[string]fileActorEntry{}
	fileActorRoots = nil
	fileActorMu.Unlock()
	t.Cleanup(func() {
		fileActorMu.Lock()
		fileActors, fileActorRoots = savedActors, savedRoots
		fileActorMu.Unlock()
	})
}

// 送られたイベントを受け取る。
type emitted struct {
	mu   sync.Mutex
	evts []collector.FileEvent
	at   []time.Time
}

func (e *emitted) emit(evt collector.FileEvent) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.evts = append(e.evts, evt)
	e.at = append(e.at, time.Now())
}

func (e *emitted) wait(t *testing.T, n int, within time.Duration) []collector.FileEvent {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		e.mu.Lock()
		if len(e.evts) >= n {
			out := append([]collector.FileEvent(nil), e.evts...)
			e.mu.Unlock()
			return out
		}
		e.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	t.Fatalf("%v 以内に %d 件送られませんでした（送られたのは %d 件）。"+
		"**待ち行列に入れたイベントが消えています**", within, n, len(e.evts))
	return nil
}

// ★★**控えが遅れて届いたら、待ってから実行主体を付けて送ること。**
//
// これがこの修正の目的そのもの。実測では外れた create の全部で、控えは
// 中央値 619ms 遅れて届いていた。
func TestADeferredCreateIsAttributedWhenTheRecordArrivesLate(t *testing.T) {
	const dos = `C:\Users\test\deferred-late.txt`
	nt := dosPathToNT(dos)
	if nt == dos {
		t.Skip("このホストでは C: の NT パスを引けません")
	}
	setupDeferred(t, 2*time.Second)

	lateBefore := fileActorMatchedLate.Load()
	missedBefore := fileActorMissed.Load()

	d := newFileActorDeferrer()
	var got emitted
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.run(ctx, got.emit)

	if !d.offer(collector.FileEvent{Path: dos, Action: "create"}, time.Now()) {
		t.Fatal("空の待ち行列に入りませんでした")
	}
	time.Sleep(60 * time.Millisecond) // ETW の控えが遅れて届く
	recordFileActor(nt, 4242)

	evts := got.wait(t, 1, time.Second)
	if evts[0].PID != 4242 {
		t.Fatalf("**遅れて届いた控えを引き当てていません**（pid=%d）。"+
			"待たずに諦めていた以前の挙動です", evts[0].PID)
	}
	if n := fileActorMatchedLate.Load() - lateBefore; n != 1 {
		t.Errorf("matched_late が %d 増えました（1 を期待）。**修正が効いたかを測れません**", n)
	}
	if n := fileActorMissed.Load() - missedBefore; n != 0 {
		t.Errorf("当たったのに missed が %d 増えました（引き直しの回数を外れに数えています）", n)
	}
}

// 控えが来なければ、期限で**実行主体なしのまま送る**こと。外れは 1 件だけ数える。
func TestADeferredCreateIsEmittedWithoutActorAfterTheWindow(t *testing.T) {
	const dos = `C:\Users\test\deferred-never.txt`
	if dosPathToNT(dos) == dos {
		t.Skip("このホストでは C: の NT パスを引けません")
	}
	const window = 150 * time.Millisecond
	setupDeferred(t, window)

	missedBefore := fileActorMissed.Load()

	d := newFileActorDeferrer()
	var got emitted
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go d.run(ctx, got.emit)

	offeredAt := time.Now()
	d.offer(collector.FileEvent{Path: dos, Action: "create"}, offeredAt)

	evts := got.wait(t, 1, 2*time.Second)
	if evts[0].PID != 0 || evts[0].Username != "" {
		t.Errorf("控えが無いのに実行主体が付いています: pid=%d user=%q", evts[0].PID, evts[0].Username)
	}
	got.mu.Lock()
	elapsed := got.at[0].Sub(offeredAt)
	got.mu.Unlock()
	if elapsed < window-20*time.Millisecond {
		t.Errorf("期限（%v）より前の %v で諦めています", window, elapsed)
	}
	// ★**引き直しの回数ぶん数えない。** 1 件の作成は 1 件の外れ。
	if n := fileActorMissed.Load() - missedBefore; n != 1 {
		t.Errorf("missed が %d 増えました（1 を期待）。**引き直しのたびに外れを数えています**", n)
	}
}

// ★**offer は決して待たないこと。** 満杯なら即座に false を返す。
//
// 待つと ReadDirectoryChangesW のループ、つまりファイル監視全体が止まる。
func TestOfferNeverBlocksTheWatcher(t *testing.T) {
	d := newFileActorDeferrer() // run は起こさない = 誰も取り出さない
	now := time.Now()
	for i := 0; i < fileActorDeferredCap; i++ {
		if !d.offer(collector.FileEvent{Path: `C:\x`}, now) {
			t.Fatalf("%d 件目で満杯になりました（容量 %d）", i+1, fileActorDeferredCap)
		}
	}
	done := make(chan bool, 1)
	go func() { done <- d.offer(collector.FileEvent{Path: `C:\overflow`}, now) }()
	select {
	case ok := <-done:
		if ok {
			t.Error("満杯なのに受け付けました")
		}
	case <-time.After(time.Second):
		t.Fatal("**満杯の待ち行列で offer が止まりました。** ファイル監視全体が止まります")
	}
}

// ★**止めるときは、待っていたものを全部送ること。** 1 件も捨てない。
//
// 待ち行列の中身は、まだどこにも送られていない本物の作成イベントである。
func TestPendingEventsAreFlushedOnShutdown(t *testing.T) {
	setupDeferred(t, time.Hour) // 期限は来ない —— 止めるしか出口が無い

	d := newFileActorDeferrer()
	var got emitted
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { d.run(ctx, got.emit); close(stopped) }()

	const n = 5
	now := time.Now()
	for i := 0; i < n; i++ {
		d.offer(collector.FileEvent{Path: `C:\Users\test\pending`, ID: string(rune('a' + i))}, now)
	}
	time.Sleep(30 * time.Millisecond) // 先頭がワーカーに取り出されて待っている状態にする
	cancel()

	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("止めてもワーカーが終わりません")
	}
	evts := got.wait(t, n, time.Second)
	if len(evts) != n {
		t.Fatalf("%d 件送られました（%d 件を期待）", len(evts), n)
	}
	seen := map[string]int{}
	for _, e := range evts {
		seen[e.ID]++
	}
	for id, c := range seen {
		if c != 1 {
			t.Errorf("イベント %q が %d 回送られました（**二重送信**）", id, c)
		}
	}
	if len(seen) != n {
		t.Errorf("異なるイベントが %d 件しかありません（%d 件を期待）。**消えたものがあります**", len(seen), n)
	}
}
