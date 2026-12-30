// Package safego は、背景 goroutine の入口で panic を回復します（台帳 P4-19）。
//
// Go は**どの goroutine でも回復されない panic があればプロセス全体を落とします**。
// `tick.Run` の周回は `runGuarded` で守られていますが、`go func()` で起動する
// 背景 goroutine の入口には回復が無く、通知 1 通の nil 参照で `server-api`
// ごと（取り込みもアラート API も）落ちる状態でした。
//
// **入口を素の `defer recover()` で包むだけでは悪化します**（台帳 P4-19 の
// 「包むのは正しい直し方ではない」）。全サービスは `restart: unless-stopped`
// なので、落ちればコンテナごと戻ってきます。ところが長寿命のワーカーを回復して
// `return` すると、**そのワーカーだけが二度と戻らず**、プロセスは生きているので
// 再起動もかかりません。だから 2 つに分けます:
//
//	Go    一度きりの仕事（通知 1 通・永続化 1 件・扇形展開の 1 本）。
//	      回復して終わる。失うのはその 1 件だけ
//	Callback  NATS 等のコールバック（1 件ずつ呼ばれる）。回復して次を待つ
//	Loop  長寿命のワーカー（購読・周期・キューの消費）。回復したら
//	      バックオフ付きで**回し直す**。短時間に panic が続けば、
//	      **意図して落とし** `restart: unless-stopped` に任せる
//
// どちらも**黙らせるためではありません**。スタックをログに残し、
// `edr_goroutine_panics_total` を増やします（`EDRGoroutinePanicked` が鳴る）。
package safego

import (
	"fmt"
	"log/slog"
	"runtime/debug"
	"time"

	"github.com/edr-platform/server/internal/metrics"
)

// Go は fn を新しい goroutine で走らせ、panic を回復します。
//
// **一度きりの仕事に使うこと。** 回復したら戻るだけで、回し直しません。
// 長く回り続けるワーカーには Loop を使ってください（回復して戻ると、
// そのワーカーは黙って消えます）。
func Go(name string, fn func()) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				report(name, "once", r, debug.Stack())
			}
		}()
		fn()
	}()
}

// Callback は、別の goroutine から 1 件ずつ呼ばれるコールバック（NATS の
// `Subscribe` / JetStream の `Consume` など）を包み、panic を回復します。
//
// **`go` 文を数えるゲートには出ない入口です。** nats.go はコールバックを
// 自分の goroutine で呼ぶので、そこでの panic もプロセスごと落とします。
// 包んだコールバックは panic したその 1 件だけを失い、購読は生きたまま
// 次のメッセージを受けます（回し直しは要らない）。JetStream のメッセージは
// Ack されないまま残るので、再配送の上限（MaxDeliver）までは届き直します。
func Callback[T any](name string, fn func(T)) func(T) {
	return func(m T) {
		defer func() {
			if r := recover(); r != nil {
				report(name, "callback", r, debug.Stack())
			}
		}()
		fn(m)
	}
}

// 回し直しの上限。window の間に maxPanics 回 panic したら、回し直しを諦めて
// プロセスを落とします。毎回同じ入力で落ちるワーカーを際限なく回し直すと、
// ログとバックオフの自己増幅ループになるだけで、直る見込みが無いためです。
var (
	maxPanics   = 5
	panicWindow = 10 * time.Minute
	baseBackoff = time.Second
	maxBackoff  = 30 * time.Second
	sleep       = time.Sleep
	now         = time.Now
)

// Loop は fn を新しい goroutine で走らせ、panic したら回し直します。
//
// fn が**普通に戻ったら終わりです**（ctx の取り消し・チャネルが閉じた等）。
// 回し直すのは panic のときだけで、間隔は 1 秒から倍々で最大 30 秒。
// 10 分間に 5 回 panic したら回復をやめて panic をそのまま上げ、プロセスを
// 落とします（コンテナの `restart: unless-stopped` が戻す）。**直らない
// 不具合を「生きているが働いていない」状態で抱え続けない**ための上限です。
//
// fn は回し直しても安全であること。とくに `defer wg.Done()` や
// `defer close(ch)` を持つ本体を Loop にしないこと（2 回目で WaitGroup が
// 負になる／閉じたチャネルを閉じる）。そういう本体は Go を使います。
func Loop(name string, fn func()) {
	go loop(name, fn)
}

func loop(name string, fn func()) {
	var recent []time.Time
	for {
		r, stack, panicked := runOnce(fn)
		if !panicked {
			return
		}
		t := now()
		cut := t.Add(-panicWindow)
		kept := recent[:0]
		for _, p := range recent {
			if p.After(cut) {
				kept = append(kept, p)
			}
		}
		recent = append(kept, t)
		if len(recent) >= maxPanics {
			report(name, "loop_giveup", r, stack)
			slog.Error("背景ワーカーの panic が続くため回し直しをやめ、プロセスを落とします",
				"goroutine", name, "panics", len(recent), "window", panicWindow.String())
			panic(fmt.Sprintf("safego: %s が %s に %d 回 panic しました: %v",
				name, panicWindow, len(recent), r))
		}
		report(name, "loop", r, stack)
		d := baseBackoff << (len(recent) - 1)
		if d > maxBackoff {
			d = maxBackoff
		}
		slog.Warn("背景ワーカーを回し直します", "goroutine", name, "after", d.String())
		sleep(d)
	}
}

// runOnce は fn を 1 回走らせます。スタックは**回復したその場で**取ります。
// 戻ってから取ると fn の枠は既に巻き戻されていて、回し直しの仕組みしか
// 写りません（panic した行が分からない）。
func runOnce(fn func()) (r any, stack []byte, panicked bool) {
	defer func() {
		if v := recover(); v != nil {
			r, stack, panicked = v, debug.Stack(), true
		}
	}()
	fn()
	return nil, nil, false
}

func report(name, kind string, r any, stack []byte) {
	metrics.GoroutinePanics.WithLabelValues(name, kind).Inc()
	slog.Error("背景 goroutine が panic しました（回復しました）",
		"goroutine", name, "kind", kind, "panic", r, "stack", string(stack))
}
