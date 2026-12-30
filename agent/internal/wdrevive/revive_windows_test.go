//go:build windows

package wdrevive

import (
	"context"
	"errors"
	"os/exec"
	"testing"
	"time"
)

// revive_windows.go の中身は、CI の Linux ジョブでは 1 行も踏まれない。
// **`Windows platform tests` は windows 専用テストを持つパッケージだけを拾う**
// ので、このファイルが無いと waitForExit も startService も検査されないまま
// になる —— 実際、ハンドルの所有権の誤りを実装中に 1 つ埋め込んでいた。

// spawn starts a process that lives until it is killed, and returns its PID.
func spawn(t *testing.T) (*exec.Cmd, int) {
	t.Helper()
	// ping は Windows に必ずあり、-n で寿命を決められる。
	cmd := exec.Command("cmd", "/c", "ping", "-n", "60", "127.0.0.1")
	if err := cmd.Start(); err != nil {
		t.Fatalf("試験用プロセスを起動できません: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
	return cmd, cmd.Process.Pid
}

// 死んだら解ける。ポーリングではなくハンドル待ちなので、**落とされた瞬間**に
// 戻ることを見る。
func TestWaitForExitReturnsWhenProcessDies(t *testing.T) {
	cmd, pid := spawn(t)

	done := make(chan error, 1)
	go func() { done <- waitForExit(context.Background(), pid) }()

	// 待ちが確立するまで少し置いてから殺す。
	time.Sleep(200 * time.Millisecond)
	_ = cmd.Process.Kill()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("プロセスが死んだら nil で戻るはず: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("プロセスが死んでも waitForExit が戻りません")
	}
}

// 生きている間は戻らない。ここで戻ると、**生きている監督者に向けて
// StartService を撃つ**ことになる。
func TestWaitForExitBlocksWhileAlive(t *testing.T) {
	_, pid := spawn(t)

	done := make(chan error, 1)
	go func() { done <- waitForExit(context.Background(), pid) }()

	select {
	case err := <-done:
		t.Fatalf("生きているのに戻りました: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
}

// ctx の取り消しで降りられる。エージェント自身の停止で止まれないと、
// 停止が待たされる。
func TestWaitForExitHonoursContext(t *testing.T) {
	_, pid := spawn(t)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- waitForExit(ctx, pid) }()

	time.Sleep(100 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("context.Canceled で戻るはず: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ctx を切っても waitForExit が戻りません")
	}
}

// 開けない PID では**エラーを返す**。ここを nil で返すと「死んだ」と読まれ、
// 生きている監督者に対して復帰処理が走る。
func TestWaitForExitFailsOnUnopenablePID(t *testing.T) {
	// 0 は Idle プロセスで、SYNCHRONIZE では開けない。
	if err := waitForExit(context.Background(), 0); err == nil {
		t.Fatal("開けない PID ではエラーを返すはず")
	}
}

// 存在しないサービスでは、固まらずにエラーを返す。**ここで固まると、
// 監督者不在の端末がそのまま放置される。**
func TestStartServiceFailsOnMissingService(t *testing.T) {
	done := make(chan error, 1)
	go func() { done <- startService("EDRWatchdogDoesNotExist_wdrevive_test") }()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("存在しないサービスで nil を返しました")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("startService が戻りません")
	}
}
