package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/edr-platform/agent/internal/logging"
)

// AgentOutputName は、監督している子プロセスの stdout/stderr を残す先です。
const AgentOutputName = "agent-stderr.log"

var (
	agentOutOnce sync.Once
	agentOutW    io.Writer = os.Stderr
)

// setupAgentOutput opens the file the supervised agent's stdout/stderr is
// mirrored into. Call once, with the directory setupFileLogger settled on.
//
// **Go はパニックのスタックを stderr に書きます。** slog には出ません。
// サービスとして動くと os.Stderr は捨てられるので、そのままでは
// **エージェントがパニックで死んだ理由がどこにも残りません。**
//
// dir は setupFileLogger が**実際に書けた**ディレクトリを渡します。自分で
// 決め直すと、watchdog.log が候補 2 に落ちた端末でだけ 2 つが離れ、
// 「片方は在るのに片方が無い」という、いちばん読み解きにくい形になります。
// dir が空（ログをどこにも開けなかった）なら、こちらも開きません。
func setupAgentOutput(dir string) io.Closer {
	if dir == "" {
		return nil
	}
	path := filepath.Join(dir, AgentOutputName)
	f, err := logging.NewRotatingFile(path, 0, 0)
	if err != nil {
		// **黙って諦めません。** ここが開けないと、エージェントがパニックで
		// 死んだ理由がどこにも残らなくなります。slog は既に生きているので
		// そちらへ、加えてログの外にも出します。
		announceLogSetup(fmt.Sprintf("エージェントの出力を %s に残せません: %v", path, err))
		return nil
	}
	agentOutOnce.Do(func() {
		// 対話起動では今までどおり端末にも出します。stderr が通常ファイルへ
		// リダイレクトされている（launchd の StandardErrorPath）ときは複製しません。
		// エージェントは全行を stdout に書くので、回転しないそのファイルが
		// agent.log と同じ速さで増えるためです（WithStdStream）。
		agentOutW = logging.WithStdStream(os.Stderr, f)
	})
	return f
}

// agentOutput returns the writer the supervised agent's output goes to.
func agentOutput() io.Writer { return agentOutW }
