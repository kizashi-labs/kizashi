package windows

import (
	"context"
	"log/slog"
	"time"
)

// recvBackoff は、生ソケットの受信が失敗したときに次の受信まで待つ。
//
// ★**受信の失敗を `continue` で受けると、1 コアを使い切って空回りする。**
// 2026-10-20、WIN-ENDPOINT-02 のエージェントが 1 コアの 100% を使い続けて
// いた。CPU プロファイル（#1563）で `WindowsDNSCollector.readPackets` の
// `Recvfrom` に張り付いているのが見え、原因は bind していない生ソケットだった
// （Windows の recvfrom は bind していないソケットに WSAEINVAL を即座に返す）。
// 同じ端末の DNS イベントは 7 日で 0 件、ETW 経路の WIN-ENDPOINT-01 は 21,143 件。
//
// 待ち時間は失敗が続くほど延ばし（minWait から maxWait まで倍々）、成功すれば
// 戻す。ログは最初の 1 回と、その後は logEvery ごとに 1 回だけ出す ——
// 毎回出すと、空回りの代わりにログが端末を埋める。
type recvBackoff struct {
	name     string
	minWait  time.Duration
	maxWait  time.Duration
	logEvery time.Duration

	fails   int
	since   int // 前回のログからの失敗回数
	lastLog time.Time
	now     func() time.Time
	sleep   func(context.Context, time.Duration) bool
}

func newRecvBackoff(name string) *recvBackoff {
	return &recvBackoff{
		name:     name,
		minWait:  100 * time.Millisecond,
		maxWait:  5 * time.Second,
		logEvery: time.Hour,
		now:      time.Now,
		sleep:    sleepCtx,
	}
}

// failed は失敗を記録して待つ。ctx が終わったら false を返す。
func (b *recvBackoff) failed(ctx context.Context, err error) bool {
	b.fails++
	b.since++
	if b.lastLog.IsZero() || b.now().Sub(b.lastLog) >= b.logEvery {
		slog.Warn("生ソケットの受信に失敗しています。間隔を空けて再試行します（このセンサーは何も捕捉できていません）",
			"sensor", b.name, "error", err, "consecutive_failures", b.fails, "failures_since_last_log", b.since)
		b.lastLog = b.now()
		b.since = 0
	}
	return b.sleep(ctx, b.wait())
}

// ok は受信できたことを記録する。続いた失敗があれば 1 行で知らせる。
func (b *recvBackoff) ok() {
	if b.fails > 0 {
		slog.Info("生ソケットの受信が回復しました", "sensor", b.name, "after_failures", b.fails)
	}
	b.fails, b.since = 0, 0
	b.lastLog = time.Time{}
}

func (b *recvBackoff) wait() time.Duration {
	d := b.minWait
	for i := 1; i < b.fails && d < b.maxWait; i++ {
		d *= 2
	}
	if d > b.maxWait {
		d = b.maxWait
	}
	return d
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
