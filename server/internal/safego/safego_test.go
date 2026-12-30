package safego

import (
	"strings"
	"sync"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"

	"github.com/edr-platform/server/internal/metrics"
)

// Go は panic を回復し、プロセスを落とさずに数える。
func TestGoRecoversAndCounts(t *testing.T) {
	before := panics(t, "t.go", "once")
	done := make(chan struct{})
	Go("t.go", func() {
		defer close(done)
		panic("boom")
	})
	<-done
	waitFor(t, func() bool {
		return panics(t, "t.go", "once") == before+1
	})
}

// Loop は panic のあと回し直し、普通に戻ったら終わる。
func TestLoopRestartsAfterPanicAndStopsOnReturn(t *testing.T) {
	restore := fastClock(t)
	defer restore()

	var mu sync.Mutex
	calls := 0
	done := make(chan struct{})
	Loop("t.loop", func() {
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		if n < 3 {
			panic("boom")
		}
		close(done)
	})
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Loop が回し直さなかった（panic の後にワーカーが消えた）")
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 3 {
		t.Fatalf("calls=%d、3 を期待（panic 2 回のあと 3 回目で普通に戻る）", calls)
	}
}

// 回し直しには上限がある。上限に達したら回復をやめて panic を上げる
// （プロセスを落とし、restart: unless-stopped に任せる）。
func TestLoopGivesUpAfterRepeatedPanics(t *testing.T) {
	restore := fastClock(t)
	defer restore()

	calls := 0
	var got any
	func() {
		defer func() { got = recover() }()
		loop("t.giveup", func() { calls++; panic("always") })
	}()
	if got == nil {
		t.Fatal("上限に達しても panic を上げなかった（直らないワーカーを抱え続ける）")
	}
	if calls != maxPanics {
		t.Fatalf("calls=%d、maxPanics=%d 回で諦めることを期待", calls, maxPanics)
	}
}

// 窓の外に出た panic は数えない（たまにしか落ちないワーカーは回し続ける）。
func TestLoopForgetsOldPanics(t *testing.T) {
	restore := fastClock(t)
	defer restore()
	clock := time.Unix(0, 0)
	now = func() time.Time { clock = clock.Add(panicWindow); return clock }

	calls := 0
	loop("t.window", func() {
		calls++
		if calls < maxPanics*2 {
			panic("rare")
		}
	})
	if calls != maxPanics*2 {
		t.Fatalf("calls=%d", calls)
	}
}

func fastClock(t *testing.T) func() {
	t.Helper()
	oldSleep, oldNow := sleep, now
	sleep = func(time.Duration) {}
	return func() { sleep, now = oldSleep, oldNow }
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("条件が満たされなかった")
}

func panics(t *testing.T, name, kind string) float64 {
	t.Helper()
	var m dto.Metric
	if err := metrics.GoroutinePanics.WithLabelValues(name, kind).Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetCounter().GetValue()
}

// 回し直す経路のスタックに、panic した関数が写っていること（巻き戻した後に
// 取ると、回し直しの仕組みしか写らない）。
func TestRunOnceCapturesTheStackOfThePanickingFrame(t *testing.T) {
	_, stack, panicked := runOnce(panicsHere)
	if !panicked {
		t.Fatal("panic を検出しなかった")
	}
	if !strings.Contains(string(stack), "panicsHere") {
		t.Fatalf("スタックに panic した関数が写っていない:\n%s", stack)
	}
}

func panicsHere() { panic("here") }
