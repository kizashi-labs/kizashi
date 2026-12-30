package graceful

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"
)

// **ctx を畳んでも HTTP サーバは止まらない。** cmd/{api,ingestion,detection} は
// SIGTERM で `cancel()` するだけで、本体は `gin.Engine.Run`
// （= `http.ListenAndServe`）の中に居座る。ここはその前提を測る。
//
// 止まらないと何が起きるか: docker は既定 10 秒、k8s は既定 30 秒だけ待って
// SIGKILL する（この repo は stop_grace_period も terminationGracePeriodSeconds も
// preStop も設定していない）。つまり**再起動のたびに猶予を使い切り、
// 処理中の要求は途中で切られる**。
func TestCancelAloneDoesNotStopTheServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") }),
		ReadHeaderTimeout: 2 * time.Second,
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	url := "http://" + ln.Addr().String()
	if !serves(t, url) {
		t.Fatal("起動直後に応答しない。試験の前提が崩れている")
	}

	// cmd/* がシグナルで行っているのはこれだけ。
	_, cancel := context.WithCancel(context.Background())
	cancel()
	time.Sleep(100 * time.Millisecond)

	if !serves(t, url) {
		t.Error("ctx を畳んだらサーバが止まった。もしそうなら cmd/* の形で良い")
	}

	// Shutdown を呼ぶと、今度は止まる。
	sctx, scancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer scancel()
	if err := srv.Shutdown(sctx); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	if serves(t, url) {
		t.Error("Shutdown 後も応答している")
	}
}

// serves reports whether the address answers an HTTP GET.
func serves(t *testing.T, url string) bool {
	t.Helper()
	c := &http.Client{Timeout: time.Second}
	resp, err := c.Get(url) //nolint:noctx // 短命な試験用の呼び出し
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}
