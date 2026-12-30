//go:build windows

package windows

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/edr-platform/agent/internal/collector"
)

// **ETW で拾った DNS には、PID だけでなくプロセス名も付けること。**
//
// 実測 (2026-11-10、1 時間): 1.4.41 の WIN-ENDPOINT-01 は DNS 106 件のうち
// PID 90 件・利用者 79 件が付いていたが、process_name は 0 件だった。
func TestFillDNSOwnerSetsBasenameAndUser(t *testing.T) {
	evt := collector.DNSEvent{PID: 4812}
	user := func(pid uint32) (string, error) {
		if pid != 4812 {
			t.Errorf("引いた PID = %d, want 4812", pid)
		}
		return `NT AUTHORITY\SYSTEM`, nil
	}
	fillDNSOwner(&evt, `C:\Program Files\Amazon\SSM\ssm-agent-worker.exe`, user)
	if evt.ProcessName != "ssm-agent-worker.exe" {
		t.Errorf("ProcessName = %q, want ssm-agent-worker.exe（フルパスではなく名前）", evt.ProcessName)
	}
	if evt.Username != `NT AUTHORITY\SYSTEM` {
		t.Errorf("Username = %q", evt.Username)
	}
}

// 引けないとき（終了済み・権限不足）は空のまま = 「不明」。作り話をしない。
func TestFillDNSOwnerLeavesUnknownEmpty(t *testing.T) {
	evt := collector.DNSEvent{PID: 9999}
	fillDNSOwner(&evt, "", func(uint32) (string, error) { return "", errors.New("access denied") })
	if evt.ProcessName != "" || evt.Username != "" {
		t.Errorf("引けないのに埋めた: %+v", evt)
	}
}

// PID 0 に "System Idle Process" を名乗らせない（pidToName は PID 0 にそれを返す）。
func TestFillDNSOwnerSkipsPIDZero(t *testing.T) {
	evt := collector.DNSEvent{PID: 0}
	called := false
	fillDNSOwner(&evt, pidToName(0), func(uint32) (string, error) { called = true; return "x", nil })
	if evt.ProcessName != "" || evt.Username != "" || called {
		t.Errorf("PID 0 に持ち主を付けた: %+v called=%v", evt, called)
	}
}

// 実機の自分のプロセスで、pidToName → fillDNSOwner が名前を付けること。
func TestFillDNSOwnerOnSelf(t *testing.T) {
	pid := uint32(os.Getpid())
	evt := collector.DNSEvent{PID: pid}
	fillDNSOwner(&evt, pidToName(pid), usernameForPID)
	if evt.ProcessName == "" || strings.ContainsAny(evt.ProcessName, `\/`) {
		t.Errorf("自分のプロセス名 = %q（空またはパス）", evt.ProcessName)
	}
}
