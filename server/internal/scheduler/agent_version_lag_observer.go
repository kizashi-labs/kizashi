package scheduler

// ─── 非カナリアが取り残されているのを鳴らす（P1-22 の隣） ────────────────
//
// 段階配布は正しく動いている。`agent_rollout_promoter` は浸す時間
// （`auto_promote_after_minutes`、既定 6 時間）のあとカナリアを全台へ昇格する。
//
// ★**それでも端末が取り残される形がある。配布の間隔が浸す時間より短いとき。**
// 「いま配っている版」は `agent_rollouts` の `started_at` が最新のものなので、
// 前の版が昇格する前に次の版がカナリアを始めると、**前の版の昇格は無意味に
// なる**（昇格しても、もう提示される版ではない）。非カナリアはその版を一度も
// 受け取らない。
//
// 実測 (2026-11-16):
//
//	04:20Z  1.4.44 カナリア開始
//	09:36Z  1.4.45 カナリア開始   ← 1.4.44 の浸し（6 時間）が終わる前
//	10:20Z  1.4.44 が all に昇格   ← もう「いま配っている版」ではない
//	→ 端末 3 台が 1.4.44 を一度も受け取らず、2 版遅れ（約 9 時間）
//
// **間隔は 5 時間 16 分で、あと 44 分短ければ非カナリアは据え置かれ続けた。**
// そしてこれを鳴らすものが無かった（`EDRAgentRolloutAwaitingPromotion` は
// カナリアの昇格待ちを鳴らすだけで、今日はそれは正常に動いていた）。
// セキュリティ製品で、修正が入った端末が 1 台だけという状態が見えないのは実害。
//
// ## 材料は新しく作らない
//
// `agents.agent_version` と `agent_rollouts` の 2 つだけ。新しい計測も
// 新しい閾値も足さない。

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/store"
	"github.com/edr-platform/server/internal/tick"
)

// agentVersionSource は稼働中の端末の版を返す側。store.AgentStore が満たす。
type agentVersionSource interface {
	ListOnlineAgentVersions(ctx context.Context) ([]store.AgentVersionRow, error)
}

// rolloutHistorySource は配布の履歴を返す側。store.AgentRolloutStore が満たす。
type rolloutHistorySource interface {
	ListAgentRollouts(ctx context.Context, limit int) ([]store.AgentRollout, error)
}

// rolloutHistoryLimit は読む履歴の本数。遅れを数えるのに使うので、
// **1 版や 2 版では足りない**（何版遅れかを数えられなくなる）。
const rolloutHistoryLimit = 50

// VersionLagSummary は艦隊の遅れ。
type VersionLagSummary struct {
	// BehindMax は最大で何版遅れているか。遅れている端末が無ければ 0。
	BehindMax int
	// BehindSeconds は、遅れている端末の版が「いま配っている版」でなくなって
	// からの最長の時間。遅れが無ければ 0。
	BehindSeconds float64
	// Unknown は、版が配布の履歴に無い端末の数。**遅れ 0 には数えない。**
	Unknown int
	// Judged は遅れを判定できた端末の数（履歴に版があったもの）。
	Judged int
	// NewerThanOffered は、提示されている版より新しい版が入っている端末。
	// **巻き戻したときに出る**（捨てた版のまま残っている端末）。遅れには
	// 数えない。
	NewerThanOffered int
	// OfferedKnown は、提示されている版を配布の履歴の中に見つけられたか。
	// false のときは**どの位置を「いま」とするか決められない**ので、
	// 呼ぶ側は系列を据え置くこと。
	OfferedKnown bool
}

// ComputeVersionLag は配布の履歴と端末の版から遅れを出す。**DB を触らない。**
//
// `rollouts` は `started_at` の降順（`ListAgentRollouts` がそう返す）。
//
// ★★**「いま」は履歴の先頭ではなく、`offered`（端末に案内している版）で
// 決める（Codex の指摘、2026-11-16）。** `EnsureAgentRollout` は
// `ON CONFLICT (version) DO NOTHING` なので、**一度配った版へ巻き戻すと、
// `started_at` が最新の行は捨てた版のまま残る。** 先頭を「いま」とすると:
//
//	巻き戻し先を動かしている端末   いつまでも「遅れている」と報告される
//	捨てた版のままの端末           「最新」と数えられる
//
// どちらも逆である。`offered` が履歴に無いときは**どの位置を「いま」と
// するかが決まらない**ので、`OfferedKnown=false` を返して呼ぶ側に据え置かせる。
//
// ★**履歴に無い版を 0 版遅れにしない。** 手で入れた版や、履歴より古い版が
// 「最新」に見えてしまう（この repo の「読めなかったものを健全と混ぜない」）。
func ComputeVersionLag(rollouts []store.AgentRollout, agents []store.AgentVersionRow, offered string, now time.Time) VersionLagSummary {
	var sum VersionLagSummary
	if len(rollouts) == 0 || offered == "" {
		return sum
	}
	// 版 → 履歴の位置（0 = いま配っている版）
	idx := make(map[string]int, len(rollouts))
	for i, r := range rollouts {
		if _, dup := idx[r.Version]; !dup {
			idx[r.Version] = i
		}
	}
	cur, ok := idx[offered]
	if !ok {
		// 案内している版が履歴に無い。**ここで 0 を返さない。**
		return sum
	}
	sum.OfferedKnown = true
	for _, a := range agents {
		i, ok := idx[a.Version]
		if !ok {
			sum.Unknown++
			continue
		}
		sum.Judged++
		if i == cur {
			continue
		}
		if i < cur {
			// 案内している版より新しい（巻き戻しの途中）。遅れではない。
			sum.NewerThanOffered++
			continue
		}
		if behind := i - cur; behind > sum.BehindMax {
			sum.BehindMax = behind
		}
		// その版が「いま配っている版」でなくなった時刻 = 1 つ新しい配布の開始。
		since := rollouts[i-1].StartedAt
		if since.IsZero() {
			continue
		}
		if d := now.Sub(since).Seconds(); d > sum.BehindSeconds {
			sum.BehindSeconds = d
		}
	}
	return sum
}

// AgentVersionLagObserver は艦隊の遅れを定期的に測る。
type AgentVersionLagObserver struct {
	agents   agentVersionSource
	rollouts rolloutHistorySource
	// offered は端末に案内している版を返す。**履歴の先頭ではなくこれを
	// 「いま」とする**（巻き戻しで先頭が捨てた版のまま残るため）。
	offered  func() string
	interval time.Duration
}

// NewAgentVersionLagObserver は既定（10 分間隔）で作る。
func NewAgentVersionLagObserver(a agentVersionSource, r rolloutHistorySource, offered func() string) *AgentVersionLagObserver {
	return &AgentVersionLagObserver{agents: a, rollouts: r, offered: offered, interval: 10 * time.Minute}
}

// WithInterval は間隔を差し替える（テスト用）。
func (o *AgentVersionLagObserver) WithInterval(d time.Duration) *AgentVersionLagObserver {
	if d > 0 {
		o.interval = d
	}
	return o
}

// Run は測り続ける。**起動直後に 1 回測る**（ticker だけだと最初の 10 分は
// 系列が出ず、「遅れが無い」と「まだ測っていない」が区別できない）。
func (o *AgentVersionLagObserver) Run(ctx context.Context) {
	if o.agents == nil || o.rollouts == nil {
		slog.Warn("版の遅れを測る相手がいません。この観測は動きません")
		return
	}
	// ★ラベルはリテラルで、ファイル名と同じにする
	// （TestEverySchedulerRecordsThatItRan が両方を見ている）。
	tick.Register("agent_version_lag_observer", o.interval)
	trackRun(ctx, "agent_version_lag_observer", o.observe)

	ticker := time.NewTicker(o.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			trackRun(ctx, "agent_version_lag_observer", o.observe)
		}
	}
}

func (o *AgentVersionLagObserver) observe(ctx context.Context) {
	// **読めなかったときに 0 を置かない。** 0 は「遅れ無し」という測定値で、
	// 読めなかったことではない。系列は前の値のまま置き、tick へ報告する。
	hist, err := o.rollouts.ListAgentRollouts(ctx, rolloutHistoryLimit)
	if err != nil {
		fail(ctx, err, "配布の履歴を読めませんでした（系列は前の値のまま）")
		return
	}
	rows, err := o.agents.ListOnlineAgentVersions(ctx)
	if err != nil {
		fail(ctx, err, "端末の版を読めませんでした（系列は前の値のまま）")
		return
	}
	if len(hist) == 0 {
		// 配布の履歴が 1 件も無いのは「遅れ 0」ではない。まだ配っていないか
		// 読めていない。系列を据え置く。
		fail(ctx, errNoRolloutHistory, "配布の履歴が 0 件です（系列は前の値のまま）")
		return
	}

	offered := ""
	if o.offered != nil {
		offered = o.offered()
	}
	if offered == "" {
		// 案内する版が無い（AGENT_LATEST_VERSION も VERSION も無い）。
		// **遅れ 0 ではなく、測れていない。**
		fail(ctx, errNoOfferedVersion, "端末に案内している版が空です（系列は前の値のまま）")
		return
	}

	sum := ComputeVersionLag(hist, rows, offered, time.Now())
	if !sum.OfferedKnown {
		// 案内している版が配布の履歴に無い。どの位置を「いま」とするかが
		// 決まらないので据え置く。
		fail(ctx, errOfferedNotInHistory, "案内している版が配布の履歴にありません（系列は前の値のまま）")
		return
	}
	metrics.AgentVersionBehindMax.Set(float64(sum.BehindMax))
	metrics.AgentVersionBehindSecondsMax.Set(sum.BehindSeconds)
	metrics.AgentVersionUnknownHosts.Set(float64(sum.Unknown))
	metrics.AgentVersionNewerThanOfferedHosts.Set(float64(sum.NewerThanOffered))
}

// errNoRolloutHistory は配布の履歴が 1 件も無いとき。
var errNoRolloutHistory = errors.New("配布の履歴が 0 件です")

// errNoOfferedVersion は端末に案内している版が空のとき。
var errNoOfferedVersion = errors.New("端末に案内している版が空です")

// errOfferedNotInHistory は案内している版が配布の履歴に無いとき。
var errOfferedNotInHistory = errors.New("案内している版が配布の履歴にありません")
