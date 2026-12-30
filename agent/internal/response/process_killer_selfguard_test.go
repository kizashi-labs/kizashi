package response

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/edr-platform/agent/internal/tamper"
)

// 自動対応で自分の監督チェーンを撃てないこと。
//
// **これがいちばん直接的な形です。** EDR が edr-agent を殺せば対応処理が
// 途中で止まり、edr-watchdog を殺せば落ちた agent を起こし直す監督者が
// 消えます。実際に検証端末で、ウォッチドッグが約6秒周期で殺されては
// 再起動する嵐を観測しました。
//
// kill そのものを差し替えて確かめます。**除外判定を消す変異が入っても、
// この検査が本物のプロセスを撃つことは無く**（killProcess はスパイ）、
// 「呼ばれてしまった」ことで変異を捕まえます。

// 自 PID は KillByPID の対象にならない。
func TestKillByPIDRefusesSelf(t *testing.T) {
	orig := killProcess
	called := false
	killProcess = func(int) error { called = true; return nil }
	t.Cleanup(func() { killProcess = orig })

	k := &ProcessKiller{}
	if err := k.KillByPID(context.Background(), os.Getpid()); err == nil {
		t.Error("自分自身の PID を kill しようとして拒否していません。" +
			"対応処理が自分を止めてしまいます")
	}
	if called {
		t.Error("自 PID なのに killProcess が呼ばれました。自己除外が効いていません")
	}
}

// 監督ウォッチドッグの PID (EDR_WATCHDOG_PID) は KillByPID の対象にならない。
func TestKillByPIDRefusesWatchdog(t *testing.T) {
	const wdPID = 424242
	t.Setenv(tamper.WatchdogPIDEnv, strconv.Itoa(wdPID))

	orig := killProcess
	called := false
	killProcess = func(int) error { called = true; return nil }
	t.Cleanup(func() { killProcess = orig })

	k := &ProcessKiller{}
	if err := k.KillByPID(context.Background(), wdPID); err == nil {
		t.Error("監督ウォッチドッグの PID を kill しようとして拒否していません")
	}
	if called {
		t.Error("ウォッチドッグ PID なのに killProcess が呼ばれました")
	}
}

// pid <= 0 は無効。負の PID は Unix ではプロセスグループを撃つため危険。
func TestKillByPIDRejectsInvalidPID(t *testing.T) {
	orig := killProcess
	called := false
	killProcess = func(int) error { called = true; return nil }
	t.Cleanup(func() { killProcess = orig })

	k := &ProcessKiller{}
	for _, pid := range []int{0, -1} {
		if err := k.KillByPID(context.Background(), pid); err == nil {
			t.Errorf("無効な PID %d を拒否していません", pid)
		}
	}
	if called {
		t.Error("無効な PID なのに killProcess が呼ばれました")
	}
}

// 名前一致の結果に自分の PID が紛れても、kill 対象から落ちること。
func TestDropProtectedPIDsRemovesSelf(t *testing.T) {
	k := &ProcessKiller{}
	const other = 999999 // 自 PID とは別の、存在しない見込みの PID
	got := k.dropProtectedPIDs([]int{os.Getpid(), other})
	if len(got) != 1 || got[0] != other {
		t.Errorf("dropProtectedPIDs = %v, want [%d] (自 PID が除外されるべき)", got, other)
	}
}

// ─── 本番経路: Executor.KillProcess ─────────────────────────────
//
// **サーバの kill_process が端末で実行されるのはここ**です
// （cmd/agent/main.go → Executor.KillProcess → ProcessManager.Kill）。
// 上の ProcessKiller は本体から使われていないので、そちらの検査だけでは
// 端末は何も守られません。

func newKillExecutor() (*Executor, *mockProcessManager, *mockAckSender) {
	pm := &mockProcessManager{}
	ack := &mockAckSender{}
	return NewExecutor(&mockIsolationManager{}, pm, &mockFileQuarantine{},
		"agent-001", "http://edr:8080", ack), pm, ack
}

// サーバから監督ウォッチドッグの PID を撃てと言われても撃たない。
func TestExecutorKillRefusesWatchdog(t *testing.T) {
	const wdPID = 424242
	t.Setenv(tamper.WatchdogPIDEnv, strconv.Itoa(wdPID))

	e, pm, ack := newKillExecutor()
	e.KillProcess(context.Background(), KillProcessCmd{
		CommandID: "kill-wd", PID: wdPID, Reason: "AI分析によるプロセス終了: test",
	})

	if len(pm.killed) != 0 {
		t.Fatalf("監督ウォッチドッグ (pid %d) を終了させました: killed=%v", wdPID, pm.killed)
	}
	if ack.calls != 1 || ack.success {
		t.Errorf("拒否を失敗として ack していません: calls=%d success=%v", ack.calls, ack.success)
	}
	if !strings.Contains(ack.errMsg, "監督") {
		t.Errorf("ack の理由から、拒否した理由が読めません: %q", ack.errMsg)
	}
}

// 自分自身と無効な PID も撃たない。
func TestExecutorKillRefusesSelfAndInvalid(t *testing.T) {
	for _, pid := range []uint32{uint32(os.Getpid()), 0} {
		e, pm, ack := newKillExecutor()
		e.KillProcess(context.Background(), KillProcessCmd{CommandID: "k", PID: pid})
		if len(pm.killed) != 0 {
			t.Errorf("pid %d を終了させました: killed=%v", pid, pm.killed)
		}
		if ack.success {
			t.Errorf("pid %d の拒否を成功として ack しています", pid)
		}
	}
}

// ★ **サーバが添えた名前では拒否しない。** ProcessName はテレメトリ由来で
// 攻撃者が決められる。edr-watchdog.exe と名乗った悪性プロセスは止まること。
// （レビュー #1255 で実測された抜け道。実体のパスでの判定は internal/selfguard。）
func TestExecutorKillIgnoresClaimedName(t *testing.T) {
	t.Setenv(tamper.WatchdogPIDEnv, "")
	e, pm, ack := newKillExecutor()
	e.KillProcess(context.Background(), KillProcessCmd{
		CommandID: "k", PID: 777777, ProcessName: "EDR-Watchdog.exe",
	})
	if len(pm.killed) != 1 || pm.killed[0] != 777777 {
		t.Errorf("edr-watchdog.exe と名乗った無関係なプロセスを終了させていません: killed=%v。"+
			"名前を変えるだけで kill を免れます", pm.killed)
	}
	if !ack.success {
		t.Errorf("失敗として ack しています: %q", ack.errMsg)
	}
}

// **除外しすぎない。** 監督チェーン以外の PID は従来どおり終了させる。
// これが無いと「全部拒否する」変異が素通りする。
func TestExecutorKillStillKillsOthers(t *testing.T) {
	t.Setenv(tamper.WatchdogPIDEnv, "424242")
	e, pm, ack := newKillExecutor()
	e.KillProcess(context.Background(), KillProcessCmd{
		CommandID: "k", PID: 777777, ProcessName: "malware.exe",
	})
	if len(pm.killed) != 1 || pm.killed[0] != 777777 {
		t.Errorf("killed = %v, want [777777]", pm.killed)
	}
	if !ack.success {
		t.Errorf("通常の終了が失敗扱いです: %q", ack.errMsg)
	}
}
