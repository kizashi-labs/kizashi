// Package tick records that a background worker ran, and whether it got
// anything done.
//
// **`internal/scheduler` の外にも、周期的に回る仕事が 37 か所あります。**
// 実測 (2026-08-12): ticker を持つ箇所は 73、うち `internal/scheduler` が
// 36、その外が 37。**外の 37 は1つも run を記録していませんでした。**
//
// `internal/scheduler` には既にこの仕組みがありました（`heartbeat.go`）。
// 「40 のワーカーのうち、計測を出していたのは3つ」という実測から作られた
// もので、**その campaign は package の中で止まっていました。** 外の
// ワーカーは、動いているのか、一度も動いていないのかを、外から区別
// できません。
//
// もう1つ、前回の続きがあります。`Fail` は `internal/scheduler` の中でしか
// 使えませんでした（`tickState` が package 内）。外の 16 か所は
// `slog.Error` 止まりで、**「回っているが何もできていない」が計測に
// 出ません。** ここへ出したので、両側が同じ形で報告できます。
package tick

import (
	"context"
	"log/slog"
	"runtime/debug"
	"sync"
	"time"

	"github.com/edr-platform/server/internal/metrics"
)

type stateKey struct{}

type state struct {
	mu sync.Mutex
	n  int
}

func (s *state) add() {
	s.mu.Lock()
	s.n++
	s.mu.Unlock()
}

func (s *state) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.n
}

// Run runs fn and records that it finished.
//
// 記録は fn が戻ってから書きます。**先に数えると、毎回パニックする
// ワーカーの計数も同じように増えます** —— それはこの仕組みの逆です。
// Register records that this worker's goroutine actually started.
//
// **呼ぶ場所が全てです。** 設定のゲートより後、実際に回り始める直前に
// 置きます。ゲートより前に置くと「止めたのに登録済み」になり、
// `edr_scheduler_registered` が区別しようとしている 2 つの状態が、
// また 1 つに潰れます。
//
// 1 回だけ呼びます。`Run` と違って周期ごとには呼びません —— これは
// 「起きたか」であって「回ったか」ではないからです。後者は
// `edr_scheduler_runs_total` の担当です。
// interval はそのワーカーの周期です。**外に出すのは、外からしか
// 「まだ 1 回目が来ていない」と「二度と来ない」を分けられないからです。**
// registered=1 で runs_total が無い状態は、周期の半分しか経っていない
// 健全なワーカーでも、結線の外れたワーカーでも、まったく同じ形をします。
// 周期を知らないアラートはこの 2 つを混ぜます（実測: 稼働 19.5h の
// 24h 周期ワーカー 2 本が warning。詳細は SchedulerInterval の注記）。
func Register(name string, interval time.Duration) {
	metrics.SchedulerRegistered.WithLabelValues(name).Set(1)
	metrics.SchedulerInterval.WithLabelValues(name).Set(interval.Seconds())
}

func Run(ctx context.Context, name string, fn func(context.Context)) {
	st := &state{}
	start := time.Now()
	runGuarded(ctx, name, st, fn)
	metrics.SchedulerRunSeconds.WithLabelValues(name).Observe(time.Since(start).Seconds())
	metrics.SchedulerRuns.WithLabelValues(name).Inc()
	metrics.SchedulerLastRunTimestamp.WithLabelValues(name).Set(float64(time.Now().Unix()))
	// 「この窓に参加した」も押す。譲った側も押すので、**警報はこちらを見る**
	// （譲る側に固定されたインスタンスの last_run が凍る問題。
	// metrics.SchedulerLastTickTimestamp の注記を参照）。
	metrics.SchedulerLastTickTimestamp.WithLabelValues(name).Set(float64(time.Now().Unix()))
	if n := st.count(); n > 0 {
		metrics.SchedulerFailures.WithLabelValues(name).Add(float64(n))
		return
	}
	metrics.SchedulerLastSuccessTimestamp.WithLabelValues(name).Set(float64(time.Now().Unix()))
}

// runGuarded calls fn and turns a panic into a failed run.
//
// **Go はどの goroutine でも回復されない panic があればプロセス全体を
// 落とします。** ここを通る周期の仕事は 167 箇所あり、そのどれか 1 つで
// nil 参照が起きれば、`server-api` が死にます ——
// **証明書の期限検査の不具合で、アラート API も取り込みも止まります。**
//
// 実測 (2026-10-06): `cmd/api` の goroutine 起動 39 箇所のうち `recover()` を
// 持つのは 3 箇所。`internal/scheduler` の周期ワーカー 42 本のうち 1 本。
// `cmd/detection` は 12 箇所すべて 0 でした。
//
// **`net/http` はハンドラの panic を回復します。** つまり HTTP 経路は
// 守られていて、背景ワーカーだけが守られていませんでした。
//
// 回復した回は**失敗として数えます**。`st.add()` するので
// `last_success` は押されず、`EDRSchedulerNeverSucceeded` と
// `EDRSchedulerRunningWithoutSucceeding` が鳴ります。**黙って飲み込む
// のではありません** —— 落ちる代わりに、外から見える形にします。
//
// スタックをログに残します。これが無いと、**どの行で落ちたのかを
// 知る手段がどこにも残りません**（以前はプロセスが落ちるので、
// runtime が標準エラーへ出していました）。
func runGuarded(ctx context.Context, name string, st *state, fn func(context.Context)) {
	defer func() {
		r := recover()
		if r == nil {
			return
		}
		metrics.SchedulerPanics.WithLabelValues(name).Inc()
		st.add()
		slog.Error("周期ワーカーが panic しました（回復して続行します）",
			"scheduler", name, "panic", r, "stack", string(debug.Stack()))
	}()
	fn(context.WithValue(ctx, stateKey{}, st))
}

// Fail records that this run could not finish part of its work, and logs it.
//
// **ログは今まで通り出します。変わるのは、それが誰かに届くかどうかだけ**
// です。`ctx` が `Run` の渡したものでないときは記録先が無いので、ログだけ
// 出して静かに続けます（起動時に一度だけ走る初期化など、回の外から
// 呼ばれる経路があるため）。
func Fail(ctx context.Context, err error, msg string, args ...any) {
	slog.Error(msg, append(args, "error", err)...)
	if st, ok := ctx.Value(stateKey{}).(*state); ok {
		st.add()
	}
}

// FailComponent records a component failure **and** marks this run as
// unfinished.
//
// **綴りが3つありました。** 実測 (2026-08-12):
//
//	fail(ctx, err, msg)                  147 箇所（internal/scheduler の中だけ）
//	metrics.BackgroundFailed(comp, ...)   72 箇所（12 package）
//	tick.Fail(ctx, err, msg)              10 箇所
//
// どれも「失敗を報告する」ですが、**答える問いが違います**:
//
//	BackgroundFailed  この部品が失敗した（edr_background_failures_total）
//	Fail              この回が仕事を終えられなかった（last_success を押さない）
//
// **`Run` で回している仕事の中で `BackgroundFailed` だけを使うと、
// 失敗は数えられるのに、その回は成功として刻まれます。** 実測 (2026-08-12):
// `Run` の中で `BackgroundFailed` を呼んでも、この回の記録は 0 件のままで、
// `last_success` が更新されます —— 毎回失敗しているワーカーが、
// 健全なワーカーと同じ姿で見えます。
//
// 実測: `Run` で回している 14 の仕事のうち **13 が `BackgroundFailed` を
// 使っていました**（6 つはそれだけ、7 つは `Fail` と混在）。
//
// ここは両方します。**部品ごとの件数は残したまま**、この回を
// 「終えられなかった」に落とします。
func FailComponent(ctx context.Context, component string, err error, msg string, args ...any) {
	metrics.BackgroundFailed(component, err, msg, args...)
	if st, ok := ctx.Value(stateKey{}).(*state); ok {
		st.add()
	}
}

// Failing reports whether this run has already given up on something.
func Failing(ctx context.Context) bool {
	st, ok := ctx.Value(stateKey{}).(*state)
	return ok && st.count() > 0
}

// WithState returns a ctx carrying a fresh record. **検査のためのものです** ——
// `Run` を通さずに `Fail` の届き先を用意したいときに使います。
func WithState(ctx context.Context) context.Context {
	return context.WithValue(ctx, stateKey{}, &state{})
}

// Failures reports how many times Fail was called under this ctx.
// **検査のためのものです。**
func Failures(ctx context.Context) int {
	st, ok := ctx.Value(stateKey{}).(*state)
	if !ok {
		return 0
	}
	return st.count()
}
