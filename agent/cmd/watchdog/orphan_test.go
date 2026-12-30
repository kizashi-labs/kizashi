package main

import (
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/edr-platform/agent/internal/agentlock"
)

// orphanEnv は下のヘルパープロセスに「孤児のふりをしろ」と伝える。
const orphanEnv = "EDR_TEST_ORPHAN_DIR"

// TestOrphanHelperProcess は本物のテストではない。**本物の別プロセス**として
// ロックを握ったまま生き続ける、孤児エージェントの身代わりである。
//
// 身代わりを本物のプロセスにしているのは、この不具合の核心が
// 「親が死んでも子が生き残る」という**プロセスの実挙動**だからだ。関数呼び出しで
// 模しても、殺す経路 (SIGTERM / TerminateProcess) も、死んだらロックが必ず
// 解放されるという前提も、どちらも検査できない。製品の判断を写したものは
// ここに何も無い —— 止めるかどうかを決めるのは製品側の reapOrphanAgent である。
func TestOrphanHelperProcess(t *testing.T) {
	dir := os.Getenv(orphanEnv)
	if dir == "" {
		t.Skip("ヘルパープロセスとして起動されていません")
	}
	h, err := agentlock.Acquire(dir)
	if err != nil {
		os.Exit(2)
	}
	defer h.Release()
	// 監督されていない孤児は、誰も止めなければ走り続ける。その状態で待つ。
	time.Sleep(60 * time.Second)
}

// TestReapOrphanAgentStopsAnUnsupervisedAgent は 2026-09-16 に実機
// (WIN-ENDPOINT-01) で起きた「エージェントが 2 つ走る」を固定する。
//
//	edr-agent    3200 15:45:51   ← 殺した旧ウォッチドッグ 6508 の子。親の死後も生き残った
//	edr-agent    3272 15:47:28   ← 新ウォッチドッグ 3856 が新たに起こしたもの
//	edr-watchdog 3856 15:47:28
//
// ウォッチドッグは自分の PID ファイルを書いて監督ループに入るだけで、**既に
// 走っているエージェントを一切見ていなかった。**
func TestReapOrphanAgentStopsAnUnsupervisedAgent(t *testing.T) {
	dataDir := t.TempDir()

	orphan := startOrphan(t, dataDir)

	if _, held, err := agentlock.Peek(dataDir); err != nil || !held {
		t.Fatalf("孤児がロックを握っていません: held=%v err=%v", held, err)
	}

	reapOrphanAgent(dataDir)

	if _, held, err := agentlock.Peek(dataDir); err != nil || held {
		t.Fatalf("孤児を止めた後もロックが握られています: held=%v err=%v", held, err)
	}
	if err := orphan.Wait(); err == nil {
		t.Fatal("孤児が正常終了しました。止められていません")
	}

	// **止めた後は新しいエージェントが起動できなければならない。** 止めただけで
	// ロックを空けないと、孤児を消した代わりに監視が止まる。
	h, err := agentlock.Acquire(dataDir)
	if err != nil {
		t.Fatalf("孤児を止めた後にロックを取れません: %v", err)
	}
	h.Release()
}

// TestReapOrphanAgentIsQuietWithoutOne は、孤児がいない通常の起動で何も
// 起きないことを固定する。ここが残骸の PID ファイルに反応して何かを殺し
// 始めると、直したつもりの不具合より悪い。
func TestReapOrphanAgentIsQuietWithoutOne(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, dir string)
	}{
		{"一度も走っていない", func(t *testing.T, dir string) {}},
		{
			"前回の残骸が残っている",
			func(t *testing.T, dir string) {
				// 生きていない PID の記録。**握られていないので無視される。**
				if err := os.WriteFile(agentlock.Path(dir),
					[]byte(`{"pid":999999,"exe":"/usr/local/bin/edr-agent"}`), 0o644); err != nil {
					t.Fatal(err)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			tt.setup(t, dir)

			done := make(chan struct{})
			go func() {
				reapOrphanAgent(dir)
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				// 猶予を待ってしまうなら「いない相手」を待っている。
				t.Fatal("孤児がいないのに reapOrphanAgent が待ち込んでいます")
			}

			h, err := agentlock.Acquire(dir)
			if err != nil {
				t.Fatalf("起動できるはずのロックが取れません: %v", err)
			}
			h.Release()
		})
	}
}

func startOrphan(t *testing.T, dataDir string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=TestOrphanHelperProcess", "-test.timeout=120s")
	cmd.Env = append(os.Environ(), orphanEnv+"="+dataDir)
	if err := cmd.Start(); err != nil {
		t.Fatalf("孤児の起動に失敗しました: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})

	// ロックを握るまで待つ。握る前に止めにかかっても何も検査できない。
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if _, held, err := agentlock.Peek(dataDir); err == nil && held {
			return cmd
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("孤児がロックを握りませんでした")
	return nil
}
