package response

import (
	"context"
	"testing"
	"time"
)

// verifyCounter は VerifyIsolation の呼ばれた回数を数える driftMock の薄い包み。
// ここで測りたいのは「ホストのファイアウォールを何回読み返したか」であって、
// 隔離の中身ではない（それは isolation_drift_test.go が見ている）。
type verifyCounter struct {
	*driftMock
	calls int
}

func (v *verifyCounter) VerifyIsolation() (bool, error) {
	v.calls++
	return v.driftMock.VerifyIsolation()
}

func newIdleDriftExecutor(iso *verifyCounter, now func() time.Time) *Executor {
	e := NewExecutor(iso, nil, nil, "agent-1", "https://10.0.0.1:8080", &mockAckSender{})
	e.now = now
	return e
}

// TestIdleDriftCheckIsThrottled は、隔離していない端末でホストの
// ファイアウォールを繰り返し読み返さないことを要求する。
//
// 2026-09-03 の実測（検証環境の Windows 端末）: 隔離していないのに
// `netsh advfirewall firewall show rule name=all` が **きっかり 120 秒周期**で
// 走り続け、プラットフォーム自身の Sigma ルール "Firewall Configuration
// Discovery Via Netsh.EXE" が 1 日 240 件発火していた。親プロセスは
// `C:\Program Files\EDR Agent\edr-agent.exe` ——**EDR が自分の動作を検知して
// いた**。1 回の列挙は 626 ルールのホストで 14.1 秒かかる。
//
// ★誤検知の側からは、これは「ルールが荒い」ようにしか見えない。ルールを
// 弱めても直らないし、弱めれば本物の探索行為を見逃す。直すべきは検知ではなく
// 「2 分ごとに全ルールを列挙する」という自分の振る舞いだった。
func TestIdleDriftCheckIsThrottled(t *testing.T) {
	iso := &verifyCounter{driftMock: &driftMock{}}
	clock := time.Date(2026, 9, 3, 0, 0, 0, 0, time.UTC)
	e := newIdleDriftExecutor(iso, func() time.Time { return clock })
	e.idleDriftInterval = 15 * time.Minute

	// 2 分間隔のティックを 1 時間ぶん。
	for i := 0; i < 30; i++ {
		e.CheckIsolationDrift(context.Background())
		clock = clock.Add(2 * time.Minute)
	}

	// 0 分 / 15 分 / 30 分 / 45 分 / 60 分 の 5 回。
	if iso.calls > 5 {
		t.Errorf("1 時間で %d 回もファイアウォールを読み返しています（期待 5 回以下）。"+
			"隔離していない端末でこれを繰り返すと、自分の netsh 実行を自分で検知します",
			iso.calls)
	}
	// 一度も見ないのは行き過ぎ——孤児ルールを検出できなくなる。
	if iso.calls == 0 {
		t.Error("1 時間で 1 回も確認していません。隔離していないときに探しているのは" +
			"「隔離していないのに残っている孤児ルール」で、これを見落とすと端末が" +
			"ネットワークから切れたまま気づけません")
	}
}

// TestIsolatedDriftCheckIsNotThrottled は、隔離中は間引かないことを要求する。
//
// 隔離中に消えたルールを貼り直すまでの時間は、そのまま封じ込めの穴になる。
// 間引きは「隔離していないとき」に限る話で、隔離中まで遅くしてはいけない。
func TestIsolatedDriftCheckIsNotThrottled(t *testing.T) {
	iso := &verifyCounter{driftMock: &driftMock{isolated: true}}
	clock := time.Date(2026, 9, 3, 0, 0, 0, 0, time.UTC)
	e := newIdleDriftExecutor(iso, func() time.Time { return clock })
	e.idleDriftInterval = 15 * time.Minute
	// 隔離済みの状態にする（lastIsolate が非 nil なら「隔離しているつもり」）。
	e.isoMu.Lock()
	e.lastIsolate = &IsolateCmd{Reason: "test"}
	e.isoMu.Unlock()

	for i := 0; i < 10; i++ {
		e.CheckIsolationDrift(context.Background())
		clock = clock.Add(2 * time.Minute)
	}

	if iso.calls != 10 {
		t.Errorf("隔離中の確認回数 = %d、期待 10（毎回）。隔離中に間引くと、"+
			"消えたルールを貼り直すまでの時間がそのまま封じ込めの穴になります",
			iso.calls)
	}
}

// TestIdleDriftChecksImmediatelyOnFirstCall は、起動直後の 1 回目を
// 間引かないことを要求する。
//
// 孤児ルールが最も見つかりやすいのは「前回の隔離を残したままエージェントが
// 再起動した直後」なので、そこを待たせては意味が薄い。
func TestIdleDriftChecksImmediatelyOnFirstCall(t *testing.T) {
	iso := &verifyCounter{driftMock: &driftMock{isolated: true}} // 孤児ルールがある状態
	clock := time.Date(2026, 9, 3, 0, 0, 0, 0, time.UTC)
	e := newIdleDriftExecutor(iso, func() time.Time { return clock })

	e.CheckIsolationDrift(context.Background())

	if iso.calls != 1 {
		t.Errorf("起動後 1 回目の確認回数 = %d、期待 1。孤児ルールは"+
			"「隔離を残したまま再起動した直後」に最も見つかりやすいので、"+
			"1 回目を待たせてはいけません", iso.calls)
	}
}
