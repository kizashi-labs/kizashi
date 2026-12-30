package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 監督している子の出力を、ファイルにも残すこと。
//
// **Go はパニックのスタックを stderr に書きます。** slog には出ません。
// サービスとして動くと os.Stderr は捨てられるので、そのままでは
// **エージェントがパニックで死んだ理由がどこにも残りません。**
//
// 検証端末で実測 (2026-09-01)。更新のたびに
//
//	exit status 2           ← Go のパニック（終了コード 2）
//	exit status 0xc0000005  ← アクセス違反
//
// が交互に出ていましたが、`Application Error` イベントも無く、agent.log にも
// 何も残っていませんでした。**落ちた理由を持っている唯一の出力を捨てていた**
// ためです。原因の特定がそこで止まりました。
func TestAgentOutputIsKept(t *testing.T) {
	// 置き場は setupFileLogger が**実際に書けた**ディレクトリを受け取ります
	// （自分で決め直すと、watchdog.log が退避先に落ちた端末でだけ 2 つが離れます）。
	logs := filepath.Join(t.TempDir(), "logs")
	if err := os.MkdirAll(logs, 0o755); err != nil {
		t.Fatalf("準備できません: %v", err)
	}

	c := setupAgentOutput(logs)
	if c == nil {
		t.Fatal("子の出力先を開けませんでした")
	}
	defer c.Close()

	if _, err := agentOutput().Write([]byte("panic: test\n")); err != nil {
		t.Fatalf("書けません: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(logs, AgentOutputName))
	if err != nil {
		t.Fatalf("%s を読めません: %v", AgentOutputName, err)
	}
	if !strings.Contains(string(b), "panic: test") {
		t.Errorf("子の出力が残っていません: %q", string(b))
	}
}

// runAgent が子の出力を捨てていないこと。
//
// **開いても、渡していなければ同じです。** os.Stderr を直接渡すと、
// サービス実行ではそこで消えます。
func TestRunAgentDoesNotDiscardChildOutput(t *testing.T) {
	src := mustReadSource(t, "main.go")

	i := strings.Index(src, "func runAgent(")
	if i < 0 {
		t.Fatal("runAgent が見つかりません。走査が届いていません")
	}
	body := src[i:]
	if end := strings.Index(body, "\nfunc "); end > 0 {
		body = body[:end]
	}

	if strings.Contains(body, "cmd.Stderr = os.Stderr") {
		t.Error("runAgent が子の stderr を os.Stderr のまま渡しています。" +
			"**サービス実行では捨てられ、パニックのスタックが残りません**")
	}
	if !strings.Contains(body, "agentOutput()") {
		t.Error("runAgent が agentOutput() を使っていません。" +
			"子の出力を残す経路を通っていません")
	}
}
