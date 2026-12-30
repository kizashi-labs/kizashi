//go:build windows

package windows

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/edr-platform/agent/internal/telemetry"
)

// **この検査は CI で走る**（`agent-os-tests.yml` の `Windows platform tests`）。
// `ci.yml` の agent ジョブ（ubuntu / GOOS=linux）では確かに対象外だが、
// windows-latest の PR ゲートが `//go:build windows` の試験を持つパッケージを
// ツリーから探して回す。詳しい経緯は `file_actor_test.go` の冒頭。
//
// 手元で回すなら Windows で `go test ./internal/platform/windows/ -run ETWLiveness`。

// 静止が silentAfter を超えたら報告し、報告は 1 回だけであること。
func TestETWLivenessReportsASilentSubscriptionOnce(t *testing.T) {
	resetETWLivenessForTest()
	t.Cleanup(resetETWLivenessForTest)

	var n atomic.Uint64
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	registerETWLiveness(ctx, "TEST-Silent", "test_TEST-Silent", 15*time.Minute, n.Load)

	base := time.Now()

	// まだ静止時間が足りない
	checkETWLiveness(base.Add(10 * time.Minute))
	if reportedCountForTest() != 0 {
		t.Fatal("silentAfter に届いていないのに報告しました")
	}

	// 超えたら報告
	checkETWLiveness(base.Add(16 * time.Minute))
	if reportedCountForTest() != 1 {
		t.Fatal("静止を報告していません。**この形が 96 時間見逃された不具合そのもの**")
	}

	// **繰り返さない。** 10 分ごとに同じ警告を出すとログが流れて読めなくなる。
	checkETWLiveness(base.Add(30 * time.Minute))
	if reportedCountForTest() != 1 {
		t.Fatal("同じ静止を繰り返し報告しています")
	}
}

// 件数が動いていれば報告しないこと。
func TestETWLivenessStaysQuietWhileEventsFlow(t *testing.T) {
	resetETWLivenessForTest()
	t.Cleanup(resetETWLivenessForTest)

	var n atomic.Uint64
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	registerETWLiveness(ctx, "TEST-Busy", "test_TEST-Busy", 15*time.Minute, n.Load)

	base := time.Now()
	for i := 1; i <= 5; i++ {
		n.Add(7)
		checkETWLiveness(base.Add(time.Duration(i) * 20 * time.Minute))
	}
	if reportedCountForTest() != 0 {
		t.Fatal("配送が続いているのに静止として報告しました")
	}
}

// 復帰したら、その旨も出して報告状態を戻すこと。
// **落ちたことだけ言って戻りを黙ると、読む人は死んだままだと思い続ける。**
func TestETWLivenessClearsAfterRecovery(t *testing.T) {
	resetETWLivenessForTest()
	t.Cleanup(resetETWLivenessForTest)

	var n atomic.Uint64
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	registerETWLiveness(ctx, "TEST-Recovers", "test_TEST-Recovers", 15*time.Minute, n.Load)

	base := time.Now()
	checkETWLiveness(base.Add(16 * time.Minute))
	if reportedCountForTest() != 1 {
		t.Fatal("静止を報告していません")
	}

	n.Add(1)
	checkETWLiveness(base.Add(20 * time.Minute))
	if reportedCountForTest() != 0 {
		t.Fatal("配送が戻ったのに報告状態が残っています")
	}

	// もう一度静止したら、また報告できること（1回きりで終わらない）
	checkETWLiveness(base.Add(40 * time.Minute))
	if reportedCountForTest() != 1 {
		t.Fatal("2 度目の静止を報告していません")
	}
}

// silentAfter は購読ごとに別であること（稀な provider を毎回叩かない）。
func TestETWLivenessHonoursPerSourceThresholds(t *testing.T) {
	resetETWLivenessForTest()
	t.Cleanup(resetETWLivenessForTest)

	var busy, rare atomic.Uint64
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	registerETWLiveness(ctx, "TEST-Busy", "test_TEST-Busy", 15*time.Minute, busy.Load)
	registerETWLiveness(ctx, "TEST-Rare", "test_TEST-Rare", 24*time.Hour, rare.Load)

	checkETWLiveness(time.Now().Add(16 * time.Minute))
	if got := reportedCountForTest(); got != 1 {
		t.Fatalf("報告が %d 件です（流量の多い購読の 1 件だけのはず）。"+
			"稀な provider の正常な静けさを毎回警告にしてはいけない", got)
	}
}

func reportedCountForTest() int {
	etwLivenessMu.Lock()
	defer etwLivenessMu.Unlock()
	n := 0
	for _, s := range etwLivenessSources {
		if s.reported {
			n++
		}
	}
	return n
}

// telemetryModeForTest は、その sensor が telemetry に何として載っているかを返す。
// 載っていなければ空。
func telemetryModeForTest(sensor string) telemetry.Mode {
	for _, st := range telemetry.Snapshot() {
		if st.Sensor == sensor {
			return st.Mode
		}
	}
	return ""
}

// ★**沈黙がサーバに届く形で残ること。**
//
// 最初の版は `slog.Warn` にしか出していなかった。この仕組みを作った動機は
// 「96 時間サーバ側に何も出なかった」ことなのに、**直した後もサーバ側には
// 何も出なかった。** ハートビートの `telemetry_mode` に載るのは telemetry だけ。
func TestETWSilenceReachesTheServer(t *testing.T) {
	resetETWLivenessForTest()
	t.Cleanup(resetETWLivenessForTest)
	const sensor = "test_etw_silence_server"
	t.Cleanup(func() { telemetry.Forget(sensor) })

	var n atomic.Uint64
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	registerETWLiveness(ctx, "TEST-Server", sensor, 15*time.Minute, n.Load)

	base := time.Now()
	if got := telemetryModeForTest(sensor); got != "" {
		t.Fatalf("premise broken: 静止の前から %q が載っています", got)
	}
	checkETWLiveness(base.Add(16 * time.Minute))
	if got := telemetryModeForTest(sensor); got != telemetry.ModeFailed {
		t.Fatalf("静止が telemetry に載っていません（%q）。**サーバからは緑のまま見えます**", got)
	}
	if telemetry.Aggregate() != telemetry.ModeFailed {
		t.Error("ハートビートに載る集約値が failed になっていません")
	}

	// 戻ったら消えること。**直らない赤は、赤でないのと同じ**（telemetry.Forget の説明）。
	n.Add(1)
	checkETWLiveness(base.Add(20 * time.Minute))
	if got := telemetryModeForTest(sensor); got != "" {
		t.Fatalf("配送が戻ったのに telemetry に %q が残っています", got)
	}
}

// ★**1 つの購読を止めても、他の購読の監視は続くこと。**
//
// 以前は監視ループを最初の登録者の ctx で回していた。その購読を止めると
// ループも止まり、sync.Once は消費済みなので二度と始まらなかった。
func TestStoppingTheFirstSubscriptionKeepsTheWatcherAlive(t *testing.T) {
	resetETWLivenessForTest()
	t.Cleanup(resetETWLivenessForTest)

	var a, b atomic.Uint64
	ctxA, cancelA := context.WithCancel(context.Background())
	ctxB, cancelB := context.WithCancel(context.Background())
	t.Cleanup(cancelB)
	registerETWLiveness(ctxA, "TEST-First", "test_first", 15*time.Minute, a.Load)
	registerETWLiveness(ctxB, "TEST-Second", "test_second", 15*time.Minute, b.Load)

	etwLivenessMu.Lock()
	cancelWatcher := etwLivenessCancel
	etwLivenessMu.Unlock()
	if cancelWatcher == nil {
		t.Fatal("premise broken: 監視ループが始まっていません")
	}

	cancelA()
	waitFor(t, func() bool { return sourceCountForTest() == 1 },
		"止めた購読が監視から外れていません")

	// 監視ループは、最初の登録者の ctx が終わっても生きていること。
	etwLivenessMu.Lock()
	still := etwLivenessCancel
	etwLivenessMu.Unlock()
	if still == nil {
		t.Fatal("最初の購読を止めたら監視ループの口が消えました")
	}
	if etwLivenessWatcherCtxForTest().Err() != nil {
		t.Fatal("最初の購読を止めたら監視ループも止まりました。" +
			"**他の購読の沈黙が、以後一切報告されません**")
	}
}

// 止めた購読は「沈黙している」と報告されず、報告中だったならサーバ側の赤も消えること。
func TestAStoppedSubscriptionIsNotLeftFailed(t *testing.T) {
	resetETWLivenessForTest()
	t.Cleanup(resetETWLivenessForTest)
	const sensor = "test_etw_stopped"
	t.Cleanup(func() { telemetry.Forget(sensor) })

	var n atomic.Uint64
	ctx, cancel := context.WithCancel(context.Background())
	registerETWLiveness(ctx, "TEST-Stopped", sensor, 15*time.Minute, n.Load)
	checkETWLiveness(time.Now().Add(16 * time.Minute))
	if telemetryModeForTest(sensor) != telemetry.ModeFailed {
		t.Fatal("premise broken: 静止が報告されていません")
	}

	cancel()
	waitFor(t, func() bool { return sourceCountForTest() == 0 }, "止めた購読が監視から外れていません")
	if got := telemetryModeForTest(sensor); got != "" {
		t.Fatalf("止めた購読の赤（%q）が残っています。**動いていない購読が永久に failed に見えます**", got)
	}
}

// 試験用のリセットが監視ループも戻すこと。**戻さないと 2 本目以降の試験で
// ループが一度も始まらず、ループが壊れていても緑のままになる。**
func TestResetRestartsTheWatcher(t *testing.T) {
	resetETWLivenessForTest()
	t.Cleanup(resetETWLivenessForTest)

	var n atomic.Uint64
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	registerETWLiveness(ctx, "TEST-Reset-1", "test_reset_1", 15*time.Minute, n.Load)
	first := etwLivenessWatcherCtxForTest()

	resetETWLivenessForTest()
	if first.Err() == nil {
		t.Fatal("リセットしても前の監視ループが止まっていません")
	}
	registerETWLiveness(ctx, "TEST-Reset-2", "test_reset_2", 15*time.Minute, n.Load)
	if etwLivenessWatcherCtxForTest().Err() != nil {
		t.Fatal("リセットの後、監視ループが始まっていません（sync.Once が消費済みのまま）")
	}
}

func etwLivenessWatcherCtxForTest() context.Context {
	etwLivenessMu.Lock()
	defer etwLivenessMu.Unlock()
	if etwLivenessCtx == nil {
		return context.Background()
	}
	return etwLivenessCtx
}

func sourceCountForTest() int {
	etwLivenessMu.Lock()
	defer etwLivenessMu.Unlock()
	return len(etwLivenessSources)
}

func waitFor(t *testing.T, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal(msg)
}
