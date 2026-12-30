package scheduler

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/metrics"
	dto "github.com/prometheus/client_model/go"
)

// fakeClaimCounter は観測ゴルーチンから呼ばれるので、**呼ばれた回数は
// atomic で持ちます。** 素の int だと `-race` が「race detected」で落とします
// （CI は `-race` 付きで回すので、手元で付け忘れると CI で初めて分かります）。
type fakeClaimCounter struct {
	n    int
	err  error
	came atomic.Int64
}

func (f *fakeClaimCounter) CountUnverifiedVersionClaims(context.Context) (int, error) {
	f.came.Add(1)
	return f.n, f.err
}

func gaugeValue(t *testing.T) float64 {
	t.Helper()
	var m dto.Metric
	if err := metrics.AgentVersionClaimUnverified.Write(&m); err != nil {
		t.Fatalf("gauge を読めません: %v", err)
	}
	return m.GetGauge().GetValue()
}

// waitForGauge は系列が want になるまで待ちます。
//
// **呼ばれた回数ではなく系列を待ちます。** 回数は Set より先に増えるので、
// 回数で待つと「呼ばれたが、まだ書いていない」瞬間を読みます。
func waitForGauge(t *testing.T, want float64) float64 {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	var got float64
	for time.Now().Before(deadline) {
		got = gaugeValue(t)
		if got == want {
			return got
		}
		time.Sleep(10 * time.Millisecond)
	}
	return got
}

// 起動直後に 1 回測ること。
//
// **ticker だけだと最初の 5 分は系列が出ません。** そのあいだ
// 「食い違いが無い」と「まだ測っていない」が区別できず、
// 不在を健全と読み違えます。
func TestVersionClaimObserverMeasuresOnStartup(t *testing.T) {
	metrics.AgentVersionClaimUnverified.Set(0)

	c := &fakeClaimCounter{n: 3}
	o := NewVersionClaimObserver(c).WithInterval(time.Hour)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go o.Run(ctx)

	if got := waitForGauge(t, 3); got != 3 {
		t.Errorf("edr_agent_version_claim_unverified = %v, want 3。"+
			"起動直後に測っていないと、ticker を待つ最初の間隔ぶん系列が出ません", got)
	}
	if n := c.came.Load(); n == 0 {
		t.Error("数える側が一度も呼ばれていません")
	}
}

// 読めなかったときに 0 を置かないこと。
//
// 0 は「食い違い無し」という**測定値**で、「読めなかった」ではありません。
// ここで 0 を置くと、DB が揺れた瞬間が「健全」に化けます。
func TestVersionClaimObserverKeepsLastValueOnError(t *testing.T) {
	metrics.AgentVersionClaimUnverified.Set(7)

	c := &fakeClaimCounter{err: errors.New("DB が落ちています")}
	o := NewVersionClaimObserver(c).WithInterval(time.Hour)
	o.observe(context.Background())

	if got := gaugeValue(t); got != 7 {
		t.Errorf("読めなかったのに系列が %v になりました。前の値 7 のままにしてください", got)
	}
}

// 数える相手がいないときに黙って回り続けないこと。
func TestVersionClaimObserverWithoutCounterReturns(t *testing.T) {
	o := NewVersionClaimObserver(nil)
	done := make(chan struct{})
	go func() {
		o.Run(context.Background())
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("数える相手がいないのに Run が返りません")
	}
}
