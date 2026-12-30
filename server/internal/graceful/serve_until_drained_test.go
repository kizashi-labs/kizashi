package graceful

import (
	"context"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

// 処理中の要求が返り終わり、after が呼ばれてから戻ること。
func TestServeUntilDrainedWaitsForInFlightRequests(t *testing.T) {
	addr := freeAddr(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	var handlerDone, afterCalled atomic.Bool
	var afterSawHandlerDone atomic.Bool

	srv := &http.Server{Addr: addr, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-release
		_, _ = io.WriteString(w, "ok")
		handlerDone.Store(true)
	})}
	stop := make(chan struct{})
	returned := make(chan error, 1)
	go func() {
		returned <- ServeUntilDrained(srv, stop, Drain{Timeout: 5 * time.Second, StreamGrace: 3 * time.Second}, func() {
			afterSawHandlerDone.Store(handlerDone.Load())
			afterCalled.Store(true)
		}, nil)
	}()

	// サーバが立つのを待つ
	var resp *http.Response
	respErr := make(chan error, 1)
	go func() {
		for i := 0; i < 100; i++ {
			r, err := http.Get("http://" + addr + "/")
			if err == nil {
				resp = r
				respErr <- nil
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		respErr <- io.ErrUnexpectedEOF
	}()
	<-entered

	close(stop) // SIGTERM 相当
	select {
	case <-returned:
		t.Fatal("処理中の要求が返る前に戻りました（main が DB を閉じて要求を切る形）")
	case <-time.After(300 * time.Millisecond):
	}

	close(release)
	if err := <-respErr; err != nil {
		t.Fatalf("要求が完了しませんでした: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "ok" {
		t.Errorf("応答 = %q, want ok（排水の途中で切られた）", body)
	}

	select {
	case err := <-returned:
		if err != nil {
			t.Fatalf("ServeUntilDrained: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("排水の後も戻りません")
	}
	if !afterCalled.Load() || !afterSawHandlerDone.Load() {
		t.Errorf("after: 呼ばれた=%v 要求の後=%v, want 両方 true（背景を畳むのは排水の後）",
			afterCalled.Load(), afterSawHandlerDone.Load())
	}
}

// 対照: 素の ListenAndServe は Shutdown を呼んだ瞬間に戻る。これが cmd/api の
// main が排水を待たずに抜けていた理由。
func TestListenAndServeReturnsBeforeShutdownCompletes(t *testing.T) {
	addr := freeAddr(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	srv := &http.Server{Addr: addr, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-release
	})}
	returned := make(chan struct{})
	go func() { _ = srv.ListenAndServe(); close(returned) }()
	go func() {
		for i := 0; i < 100; i++ {
			if r, err := http.Get("http://" + addr + "/"); err == nil {
				_ = r.Body.Close()
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	<-entered
	go func() { _ = srv.Shutdown(t.Context()) }()
	select {
	case <-returned:
		// 要求はまだ処理中なのに戻った
	case <-time.After(2 * time.Second):
		t.Fatal("ListenAndServe が Shutdown の途中で戻りませんでした（前提が変わった）")
	}
}

// 切られるまで返らない要求（SSE）は、StreamGrace を過ぎたら ctx を取り消して
// 抜けさせる。実測 (2026-11-09) では、これが無いと排水が上限の 8 秒まで終わらず、
// docker restart は SIGKILL の直前（9.5 秒）だった。
func TestServeUntilDrainedCutsStreamsAfterGrace(t *testing.T) {
	addr := freeAddr(t)
	entered := make(chan struct{})
	var sawCancel atomic.Bool
	srv := &http.Server{Addr: addr, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.(http.Flusher).Flush()
		close(entered)
		<-r.Context().Done() // SSE のハンドラと同じ抜け方
		sawCancel.Store(true)
	})}
	stop := make(chan struct{})
	returned := make(chan time.Duration, 1)
	go func() {
		_ = ServeUntilDrained(srv, stop, Drain{Timeout: 5 * time.Second, StreamGrace: 300 * time.Millisecond}, nil, nil)
	}()
	go func() {
		for i := 0; i < 100; i++ {
			if r, err := http.Get("http://" + addr + "/"); err == nil {
				_, _ = io.Copy(io.Discard, r.Body)
				_ = r.Body.Close()
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	<-entered
	start := time.Now()
	go func() {
		close(stop)
	}()
	// ServeUntilDrained の戻りを、ListenAndServe の戻りではなく drained で測る
	done := make(chan struct{})
	go func() {
		for !sawCancel.Load() {
			time.Sleep(10 * time.Millisecond)
		}
		returned <- time.Since(start)
		close(done)
	}()
	select {
	case d := <-returned:
		if d > 2*time.Second {
			t.Errorf("SSE が抜けるまで %v（StreamGrace 300ms のはず）", d)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("SSE が排水の上限まで抜けません（ctx が取り消されていない）")
	}
}

// after のあと、final（終了時の保存）が終わるまで戻らない。以前は main が待たずに
// DB を閉じ、保存が closed pool で全部失敗していた（再起動 1 回で 134 行）。
func TestServeUntilDrainedWaitsForFinalFlush(t *testing.T) {
	addr := freeAddr(t)
	srv := &http.Server{Addr: addr, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})}
	bg, cancel := context.WithCancel(context.Background())
	var final sync.WaitGroup
	var saved atomic.Bool
	final.Add(1)
	go func() {
		defer final.Done()
		<-bg.Done()                        // 背景の ctx が切れたら
		time.Sleep(200 * time.Millisecond) // 終了時の保存
		saved.Store(true)
	}()
	stop := make(chan struct{})
	returned := make(chan struct{})
	go func() {
		_ = ServeUntilDrained(srv, stop, Drain{Timeout: time.Second, StreamGrace: 500 * time.Millisecond, Final: 2 * time.Second}, cancel, &final)
		close(returned)
	}()
	time.Sleep(100 * time.Millisecond)
	close(stop)
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("戻りません")
	}
	if !saved.Load() {
		t.Error("終了時の保存を待たずに戻りました（main がこのあと DB を閉じる）")
	}
}
