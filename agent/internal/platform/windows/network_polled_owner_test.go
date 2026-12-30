//go:build windows

package windows

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/edr-platform/agent/internal/collector"
)

// **ポーリング経路の接続にも、ETW 経路と同じ形で持ち主を付けること。**
//
// 実測 (2026-11-09、6 時間): ETW 経路の WIN-ENDPOINT-01 は network の利用者名が
// 91.9%、ポーリング経路（ETW を有効にしていない既定）の WIN-ENDPOINT-02 は 0.0%。
// しかも ENDPOINT-02 の process_name はフルパスで、ENDPOINT-01 は `svchost.exe` だった:
//
//	ENDPOINT-02  "process_name": "C:\\Program Files\\Amazon\\SSM\\ssm-agent-worker.exe"
//	ENDPOINT-01  "process_name": "svchost.exe", "image_path": "C:\\Windows\\System32\\svchost.exe"
func TestFillPolledOwnerMatchesTheETWShape(t *testing.T) {
	evt := collector.NetworkEvent{PID: 3432}
	user := func(pid uint32) (string, error) {
		if pid != 3432 {
			t.Errorf("引いた PID = %d, want 3432", pid)
		}
		return `NT AUTHORITY\SYSTEM`, nil
	}
	fillPolledOwner(&evt, `C:\Program Files\Amazon\SSM\ssm-agent-worker.exe`, user)

	if evt.ProcessName != "ssm-agent-worker.exe" {
		t.Errorf("ProcessName = %q, want ssm-agent-worker.exe（パスは ImagePath へ）", evt.ProcessName)
	}
	if evt.ImagePath != `C:\Program Files\Amazon\SSM\ssm-agent-worker.exe` {
		t.Errorf("ImagePath = %q", evt.ImagePath)
	}
	if evt.Username != `NT AUTHORITY\SYSTEM` {
		t.Errorf("Username = %q, want NT AUTHORITY\\SYSTEM", evt.Username)
	}
}

// 引けないときは埋めない（空は「不明」。空文字を利用者名として流すと、全プロセスが
// 「空文字という利用者」に合流する —— usernameForPID のコメント）。
func TestFillPolledOwnerLeavesUnknownEmpty(t *testing.T) {
	evt := collector.NetworkEvent{PID: 4}
	fillPolledOwner(&evt, "", func(uint32) (string, error) { return "", errors.New("access denied") })
	if evt.Username != "" || evt.ProcessName != "" || evt.ImagePath != "" {
		t.Errorf("引けなかったのに埋めました: %+v", evt)
	}
}

// pidToName は PID 0 に "System Idle Process" を返す。パスではないので ImagePath に
// 入れない（EnrichNetwork は ImagePath が埋まっていると何もしない）。
func TestFillPolledOwnerDoesNotTreatANameAsAPath(t *testing.T) {
	evt := collector.NetworkEvent{PID: 0}
	fillPolledOwner(&evt, "System Idle Process", func(uint32) (string, error) { return "", errNoPID })
	if evt.ImagePath != "" {
		t.Errorf("ImagePath = %q, want 空（パスではない）", evt.ImagePath)
	}
	if evt.ProcessName != "System Idle Process" {
		t.Errorf("ProcessName = %q", evt.ProcessName)
	}
}

// 実物の経路でも利用者名が付くこと。テストのプロセス自身を持ち主に見立てる
// （自分のトークンは必ず開ける）。
func TestFillPolledOwnerResolvesTheRealOwner(t *testing.T) {
	pid := uint32(os.Getpid())
	evt := collector.NetworkEvent{PID: pid}
	fillPolledOwner(&evt, pidToName(pid), usernameForPID)
	if !strings.Contains(evt.Username, `\`) {
		t.Errorf("Username = %q, want DOMAIN\\user", evt.Username)
	}
	if !strings.HasSuffix(strings.ToLower(evt.ImagePath), ".exe") || strings.ContainsAny(evt.ProcessName, `\/`) {
		t.Errorf("ImagePath = %q, ProcessName = %q", evt.ImagePath, evt.ProcessName)
	}
}
