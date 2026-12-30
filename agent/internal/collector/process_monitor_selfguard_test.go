package collector

import (
	"context"
	"os"
	"testing"

	v1 "github.com/edr-platform/proto/agent/v1"
)

type discardSender struct{}

func (discardSender) SendEvents(context.Context, *v1.EventBatch) error { return nil }

// ブロックルールが EDR 自身に一致しても、終了させない。
//
// ルールは名前のパターンなので、edr* や *agent* のように書くと自分や監督
// ウォッチドッグに当たる。当たると 5 秒ごとに監督チェーンを撃つ。
// kill は差し替えてあるので、判定を消す変異が入っても検査プロセスは死なない。
func TestBlockRuleDoesNotKillSelf(t *testing.T) {
	var killed []int
	orig := killProcess
	killProcess = func(pid int) error { killed = append(killed, pid); return nil }
	t.Cleanup(func() { killProcess = orig })

	m := NewProcessMonitor(discardSender{}, "agent-1", "", 0, 0)
	rule := ProcessBlockRule{Name: "edr*", Action: "block"}
	m.handleMatch(context.Background(), ProcessInfo{PID: os.Getpid(), Name: "edr-agent"}, rule)

	if len(killed) != 0 {
		t.Fatalf("ブロックルールでエージェント自身 (pid %d) を終了させました: %v", os.Getpid(), killed)
	}
}

// 除外しすぎない。自分以外は従来どおり終了させる。
func TestBlockRuleStillKillsOthers(t *testing.T) {
	var killed []int
	orig := killProcess
	killProcess = func(pid int) error { killed = append(killed, pid); return nil }
	t.Cleanup(func() { killProcess = orig })

	m := NewProcessMonitor(discardSender{}, "agent-1", "", 0, 0)
	rule := ProcessBlockRule{Name: "mimikatz", Action: "block"}
	m.handleMatch(context.Background(), ProcessInfo{PID: 999999, Name: "mimikatz.exe"}, rule)

	if len(killed) != 1 || killed[0] != 999999 {
		t.Fatalf("killed = %v, want [999999]", killed)
	}
}
