package graceful

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"
)

// Drain は ServeUntilDrained の時間の配分です。
type Drain struct {
	// Timeout は排水全体の上限（docker の既定の猶予 10 秒の内側に収める）。
	Timeout time.Duration
	// StreamGrace は、排水を始めてから**まだ返っていない要求の ctx を取り消す**
	// までの時間。SSE のように切られるまで返らない要求を抜けさせるため。
	// 普通の要求はこの間に返るので、取り消されない。
	StreamGrace time.Duration
	// Final は after を呼んだあと、final に登録した後片付け（終了時の保存）を
	// 待つ上限。
	Final time.Duration
}

// ServeUntilDrained は srv を動かし、stop が閉じたら排水して、**排水が終わり
// after を呼び、final が終わるまで**戻りません。
//
// ★`http.Server.ListenAndServe` は、`Shutdown` を呼んだ**瞬間に**
// `ErrServerClosed` を返します（net/http の文書: "Make sure the program
// doesn't exit and waits instead for Shutdown to return."）。cmd/api は
// それを待たずに main を抜けていました（#1813 で修正）。
//
// ★**#1813 だけでは足りませんでした（実測 2026-11-09、検証 EC2 で api を再起動）:**
//
//		12:29:16 シャットダウン中...
//		12:29:24 排水が時間内に終わりませんでした error="context deadline exceeded"
//		12:29:24 anomaly_detector: failed to save baseline ... error="closed pool"  ×134 行
//		（docker restart の所要 9.5 秒。SIGKILL の 10 秒の直前）
//
//	  - **排水が 8 秒の上限まで終わらなかった。** `Shutdown` は処理中の要求の ctx を
//	    取り消さないので、SSE（`/ws/alerts` など。画面の通知トーストが常に
//	    張っている）は切られるまで返らない。そこで StreamGrace を過ぎても残って
//	    いる要求の ctx を取り消す。SSE は 6 か所とも `r.Context().Done()` で抜ける
//	  - **終了時の保存が閉じたプールに当たった。** 異常検知は ctx が切れると
//	    ベースラインを最後にもう一度保存する（RunPersistence）。main はそれを
//	    待たずに戻り、defer で DB を閉じていた。**再起動のたびに、前回の保存から
//	    の学習（既定で最長 10 分）が失われていた。** final を待ってから戻る
func ServeUntilDrained(srv *http.Server, stop <-chan struct{}, d Drain, after func(), final *sync.WaitGroup) error {
	inflight := &requestCanceller{cancels: map[*int]context.CancelFunc{}}
	srv.Handler = inflight.wrap(srv.Handler)

	drained := make(chan struct{})
	go func() {
		defer close(drained)
		<-stop
		ctx, cancel := context.WithTimeout(context.Background(), d.Timeout)
		defer cancel()
		if d.StreamGrace > 0 {
			t := time.AfterFunc(d.StreamGrace, func() {
				if n := inflight.cancelAll(); n > 0 {
					slog.Info("排水中に返らない要求を切りました（SSE など）", "count", n, "after", d.StreamGrace)
				}
			})
			defer t.Stop()
		}
		if err := srv.Shutdown(ctx); err != nil {
			slog.Warn("排水が時間内に終わりませんでした", "error", err)
		}
		if after != nil {
			after()
		}
		if final != nil {
			waitFor(final, d.Final)
		}
	}()

	err := srv.ListenAndServe()
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		// 起動できなかった（ポートが塞がっている等）。排水するものは無い。
		return err
	}
	<-drained
	return nil
}

// waitFor は wg を最長 limit だけ待ちます。
func waitFor(wg *sync.WaitGroup, limit time.Duration) {
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(limit):
		slog.Warn("終了時の後片付けが時間内に終わりませんでした", "limit", limit)
	}
}

// requestCanceller は処理中の要求の ctx を覚えておき、まとめて取り消します。
type requestCanceller struct {
	mu      sync.Mutex
	cancels map[*int]context.CancelFunc
}

func (rc *requestCanceller) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithCancel(r.Context())
		key := new(int)
		rc.mu.Lock()
		rc.cancels[key] = cancel
		rc.mu.Unlock()
		defer func() {
			rc.mu.Lock()
			delete(rc.cancels, key)
			rc.mu.Unlock()
			cancel()
		}()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (rc *requestCanceller) cancelAll() int {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	for _, c := range rc.cancels {
		c()
	}
	return len(rc.cancels)
}
