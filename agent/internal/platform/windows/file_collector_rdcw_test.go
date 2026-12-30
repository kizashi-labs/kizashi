//go:build windows

package windows

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"
	"unsafe"

	"github.com/edr-platform/agent/internal/collector"
)

// 1.4.20 では全端末のファイル監視が起動直後に止まった（newNotifyBuffer 参照）。
// 単体試験はどれも通っていた —— **本物の ReadDirectoryChangesW を 1 度も
// 呼んでいなかった**からである。ここでは実際にディレクトリを監視し、
// 操作がイベントとして出てくるところまで見る。
func TestWatchDirectoryDeliversRealEvents(t *testing.T) {
	dir := t.TempDir()
	c := NewWindowsFileCollector()
	c.SetPaths([]string{dir}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := make(chan collector.FileEvent, 64)
	if err := c.Start(ctx, out); err != nil {
		t.Fatal(err)
	}
	// 以前はここで Stop を呼べなかった（Stop が CloseHandle で待ちを解こうと
	// して戻らず、試験が 10 分止まった）。いまは CancelIoEx で解く。
	t.Cleanup(func() { stopWithin(t, c, stopDeadline) })

	e := waitFirstEvent(t, dir, out)
	if e.Path == "" || e.Action == "" {
		t.Fatalf("path / action が空のイベント: %+v", e)
	}
}

// stopDeadline は、Stop が戻るべき時間。Stop 自身は stopWaitTimeout（5 秒）で
// 諦めるので、それより長く、試験全体の上限よりずっと短くする。
const stopDeadline = 10 * time.Second

// stopWithin calls c.Stop and fails the test if it does not return within d
// or returns an error. **戻らない Stop で試験全体を止めない**ために、別の
// ゴルーチンで呼ぶ（戻らなければそのゴルーチンは漏れるが、失敗は報告される）。
func stopWithin(t *testing.T, c *WindowsFileCollector, d time.Duration) {
	t.Helper()
	errc := make(chan error, 1)
	begin := time.Now()
	go func() { errc <- c.Stop() }()
	select {
	case err := <-errc:
		if err != nil {
			t.Errorf("Stop が error を返した（%s）: %v", time.Since(begin).Round(time.Millisecond), err)
		}
	case <-time.After(d):
		t.Fatalf("Stop が %s 以内に戻らない（待機中の ReadDirectoryChangesW を解けていない）", d)
	}
	c.mu.Lock()
	left := len(c.handles)
	c.mu.Unlock()
	if left != 0 {
		t.Errorf("Stop の後も監視が %d 本残っている", left)
	}
}

// 監視が ReadDirectoryChangesW で待っているところへ Stop を呼び、数秒で戻ること。
//
// 手元の Windows で実測 (2026-09-29): 以前の Stop（CloseHandle で解く）は、
// 最初のイベントを受けた後で呼ぶと戻らず、試験が 10 分止まった。
// 最初のイベントを受けた後なら、監視は確実に次の呼び出しで待っている
// （初回の呼び出しに入る前の Stop は stopping の検査で抜けるので、それでは
// 待ちの取り消しを試せない）。
func TestStopReturnsPromptlyWhileWatchIsPending(t *testing.T) {
	dir := t.TempDir()
	c := NewWindowsFileCollector()
	c.SetPaths([]string{dir}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := make(chan collector.FileEvent, 64)
	if err := c.Start(ctx, out); err != nil {
		t.Fatal(err)
	}

	waitFirstEvent(t, dir, out)
	// 通知の残りを処理し終えて、次の呼び出しで待つところまで進ませる。
	time.Sleep(500 * time.Millisecond)

	begin := time.Now()
	stopWithin(t, c, stopDeadline)
	t.Logf("Stop は %s で戻った", time.Since(begin).Round(time.Millisecond))

	// 止まった監視からはもう何も出ない。
	for len(out) > 0 {
		<-out
	}
	_ = os.WriteFile(filepath.Join(dir, "after-stop.txt"), []byte("x"), 0o644)
	select {
	case e := <-out:
		t.Errorf("Stop の後にイベントが出た: %+v", e)
	case <-time.After(time.Second):
	}
}

// Start の直後、監視がまだ始まっていないうちに Stop しても、あとから監視が
// 始まってしまわないこと（addHandle が断る）。
func TestStopRightAfterStartLeavesNoWatcher(t *testing.T) {
	dir := t.TempDir()
	c := NewWindowsFileCollector()
	c.SetPaths([]string{dir}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := make(chan collector.FileEvent, 64)
	if err := c.Start(ctx, out); err != nil {
		t.Fatal(err)
	}
	stopWithin(t, c, stopDeadline)

	// 監視のゴルーチンが Stop より後に CreateFile まで進んでも、登録を
	// 断られて抜ける。少し待ってから書いて、何も出ないことを見る。
	time.Sleep(500 * time.Millisecond)
	_ = os.WriteFile(filepath.Join(dir, "after-stop.txt"), []byte("x"), 0o644)
	select {
	case e := <-out:
		t.Errorf("Stop の後に監視が始まり、イベントが出た: %+v", e)
	case <-time.After(time.Second):
	}
	c.mu.Lock()
	left := len(c.handles)
	c.mu.Unlock()
	if left != 0 {
		t.Errorf("Stop の後に監視が %d 本登録された", left)
	}
}

// waitFirstEvent writes to dir until the watcher reports something.
//
// 監視の開始（CreateFile → 初回の ReadDirectoryChangesW）を待つ手段が
// 無いので、書き続けて最初の 1 件を待つ。
func waitFirstEvent(t *testing.T, dir string, out <-chan collector.FileEvent) collector.FileEvent {
	t.Helper()
	p := filepath.Join(dir, "probe.txt")
	deadline := time.After(10 * time.Second)
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for i := 0; ; i++ {
		select {
		case e := <-out:
			return e
		case <-tick.C:
			_ = os.WriteFile(p, []byte{byte(i)}, 0o644)
		case <-deadline:
			t.Fatal("10 秒書き続けてもファイルイベントが 1 件も出ない（監視ループが初回で止まっている）")
		}
	}
}

// バッファの境界は ReadDirectoryChangesW の要件。**配置の偶然で揃うことはある**
// ので、上の試験が通っても境界の保証にはならない。型で保証していることを見る。
func TestNewNotifyBufferIsDWORDAligned(t *testing.T) {
	for i := 0; i < 16; i++ {
		b := newNotifyBuffer()
		if len(b) != 65536 {
			t.Fatalf("len = %d, want 65536", len(b))
		}
		if a := uintptr(unsafe.Pointer(&b[0])) % 4; a != 0 {
			t.Fatalf("バッファ先頭が DWORD 境界にない: addr mod 4 = %d", a)
		}
	}
}

// watchDirectory が受け取りバッファを newNotifyBuffer から取っていること。
// `make([]byte, …)` に戻すと、境界はまた watchDirectory のフレーム配置次第になり、
// **関係の無い分岐を足しただけで監視が全部止まる**。
func TestWatchDirectoryTakesItsBufferFromNewNotifyBuffer(t *testing.T) {
	src, err := os.ReadFile("file_collector.go")
	if err != nil {
		t.Fatal(err)
	}
	body := regexp.MustCompile(`(?s)func \(c \*WindowsFileCollector\) watchDirectory\(.*?\n}\n`).Find(src)
	if body == nil {
		t.Fatal("watchDirectory が見つからない")
	}
	if !regexp.MustCompile(`buf := newNotifyBuffer\(\)`).Match(body) {
		t.Error("watchDirectory が newNotifyBuffer() を使っていない")
	}
	if regexp.MustCompile(`make\(\[\]byte`).Match(body) {
		t.Error("watchDirectory に make([]byte …) がある。受け取りバッファは newNotifyBuffer() から取ること")
	}
}
