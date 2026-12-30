package scheduler

import (
	"context"
	"log/slog"
	"time"

	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/tick"
)

// ─── 版の申告と実体の食い違いを測る（migration 519） ─────────────────────
//
// #1430 で、未認証のハートビートが申告した身元（hostname / IP / 版 / OS）を
// 捨てるようにした。なりすましで端末の行を書き換えられないようにするためで、
// そこは変えない。**捨てた結果として起きたことを測るのがこのワーカー。**
//
// 2026-10-06 の実測: WIN-ENDPOINT-01 は 1.4.25 を稼働していたのに
// agents.agent_version は 1.4.21 のままだった。api は 90 分で 182 回
// 「未認証の要求が申告した身元の値を無視しました」を WARN に出していたが、
// **WARN は docker logs にしか出ない**ので、
//
//   - 版が古いことに気づく手段が無く、
//   - 気づいても「端末が落ちた」のか「表示が古い」のか区別できなかった。
//
// ここが 0 でない間は、画面の版を信じてはいけない。原因は運用側の 2 つの
// どちらかで、**どちらもこの系列が出るまで見えなかった**:
//
//   - 端末が mTLS の gRPC ハートビートに繋げず REST に落ちている
//     （api の gRPC が公開されていない、など）
//   - 移行モードのまま端末が秘密値を提示していない

// versionClaimCounter は数える側。store.AgentStore が満たす。
type versionClaimCounter interface {
	CountUnverifiedVersionClaims(ctx context.Context) (int, error)
}

// VersionClaimObserver は食い違いの台数を定期的に測る。
type VersionClaimObserver struct {
	counter  versionClaimCounter
	interval time.Duration
}

// NewVersionClaimObserver は既定（5 分間隔）で作る。
func NewVersionClaimObserver(c versionClaimCounter) *VersionClaimObserver {
	return &VersionClaimObserver{counter: c, interval: 5 * time.Minute}
}

// WithInterval は間隔を差し替える（テスト用）。
func (o *VersionClaimObserver) WithInterval(d time.Duration) *VersionClaimObserver {
	if d > 0 {
		o.interval = d
	}
	return o
}

// Run は測り続ける。
//
// **起動直後に 1 回測ります。** ticker だけだと最初の 5 分は系列が出ず、
// 「食い違いが無い」と「まだ測っていない」が区別できません
// （不在は健全の証拠ではない）。
func (o *VersionClaimObserver) Run(ctx context.Context) {
	if o.counter == nil {
		slog.Warn("版の申告を数える相手がいません。この観測は動きません")
		return
	}
	// **登録はゲートより後**。前に置くと「止めたのに登録済み」になり、
	// EDRSchedulerRegisteredButNeverRan が健全でも鳴り続けます。
	// ★**ラベルはリテラルで、ファイル名と同じにします。**
	// `TestEverySchedulerRecordsThatItRan` が両方を見ています ——
	// const だと走査がその 1 本を取りこぼし、名前がずれると
	// メトリクスから探す人がソースに辿り着けません。
	tick.Register("agent_version_claim_observer", o.interval)
	trackRun(ctx, "agent_version_claim_observer", o.observe)

	ticker := time.NewTicker(o.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			trackRun(ctx, "agent_version_claim_observer", o.observe)
		}
	}
}

func (o *VersionClaimObserver) observe(ctx context.Context) {
	n, err := o.counter.CountUnverifiedVersionClaims(ctx)
	if err != nil {
		// **読めなかったときに 0 を置きません。** 0 は「食い違い無し」という
		// 測定値で、読めなかったことではありません。前の値のまま置きます。
		//
		// 報告は `fail`（= `tick.Fail`）へ。**`slog.Warn` では届きません** ——
		// Warn は運用の設定で最初に切られる段で、しかもこの回が仕事を
		// 終えられなかったことを `edr_scheduler_last_success_timestamp_seconds`
		// に残せません。食い違いを測れていないのに「観測は動いている」に
		// 見えるのが、この項目そのものの失敗の形です。
		fail(ctx, err, "版の申告の食い違いを数えられませんでした（系列は前の値のまま）")
		return
	}
	metrics.AgentVersionClaimUnverified.Set(float64(n))
}
