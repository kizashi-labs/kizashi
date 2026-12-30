package agentdist

import (
	"context"
	"log/slog"
	"time"

	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/tick"
)

// DefaultObserveInterval は測り直す間隔です。
//
// **起動時に 1 回では足りません。** 配布物は main への push で CI が自動配信
// するので、**api を再起動しなくても入れ替わります**。2026-09-10 に実際に
// それが起き、13 件すべてがマニフェストと不一致のまま 1 日近く気づかれません
// でした。
//
// 5 分なのは、壊れてから気づくまでの時間を「次の配備までの数時間」から
// 「数分」に縮めるためです。CheckManifest はディレクトリ 1 つの読み込みと
// SHA-256 計算で、対象は 13 件・約 115MB —— 5 分ごとなら十分軽いです。
const DefaultObserveInterval = 5 * time.Minute

// Observe は現在の配布状態を指標に反映し、その状態を返します。
//
// **判定は CheckManifest をそのまま使います。** 同じ事実を 2 か所で判定すると
// 片方だけが古くなるので、新しい判定は作りません。
func Observe(binDir, advertisedVersion string) ManifestState {
	st := CheckManifest(binDir, advertisedVersion)
	if st.Deliverable() {
		metrics.AgentManifestDeliverable.Set(1)
	} else {
		metrics.AgentManifestDeliverable.Set(0)
	}
	metrics.AgentManifestBadArtifacts.Set(float64(len(st.Mismatched) + len(st.Missing)))

	// ★**該当する 1 つだけでなく、全部を毎回書きます。**
	//
	// 原因が `signature_invalid` から `version_mismatch` に変わったとき、
	// 前の系列を 0 に戻さないと **1 のまま残り、直した原因が鳴り続けます**。
	// 配れるようになったときも同じで、全部 0 にしないと最後の原因が残ります。
	//
	// 語は有限（AllFaultCauses）なので、毎回書いても系列は増えません。
	cause := st.Cause()
	for _, c := range AllFaultCauses {
		v := 0.0
		if c == cause {
			v = 1
		}
		metrics.AgentManifestFault.WithLabelValues(c).Set(v)
	}

	// 署名待ち（Place が held にした一式）。配れるかとは別の事実なので、
	// deliverable / fault には混ぜません。
	staged := ""
	if st.Staged != nil {
		staged = st.Staged.State
	}
	for _, s := range AllStagedStates {
		v := 0.0
		if s == staged {
			v = 1
		}
		metrics.AgentDistStaged.WithLabelValues(s).Set(v)
	}

	// 変種を名乗る配布物が、その変種の中身を持っているか。**配れるかとは別の
	// 事実なので、deliverable / fault には混ぜません**（staged と同じ扱い）。
	// 語は有限（AllVariants × AllVariantStates）なので、毎回全部書いても
	// 系列は増えません。
	for _, vc := range st.Variants {
		for _, s := range AllVariantStates {
			v := 0.0
			if s == vc.State {
				v = 1
			}
			metrics.AgentVariantContent.WithLabelValues(vc.Variant, s).Set(v)
		}
	}
	return st
}

// Watch は Observe を周期的に繰り返します。goroutine で呼ぶ想定です。
//
// **状態が変わったときだけログに出します。** 5 分ごとに同じ WARN を出すと、
// 本当に変わった瞬間がログの中に埋もれます。指標は毎回更新します
// （指標が古いままだと、その 0 が「壊れている」なのか「測っていない」なのか
// 区別が付きません）。
// tracker は nil を渡せます（記録先が無い構成）。nil でもログと指標は出ます。
func Watch(ctx context.Context, binDir, advertisedVersion string, interval time.Duration, tracker *ContentTracker) {
	if interval <= 0 {
		interval = DefaultObserveInterval
	}
	// ★**1 周ごとに `tick.Run` で包みます。**
	//
	// 包まないと、`edr_scheduler_last_run_timestamp_seconds` にこのワーカーが
	// 出ません。**「回っていて配布が健全」と「一度も回っていない」が、
	// どちらも `deliverable` を動かさないので区別できません。**
	//
	// これは私がこの PR で直そうとしている欠陥そのものです ——
	// 「判定はあるが、動いていることを誰も測っていない」。
	// `TestEveryPeriodicWorkerRecordsThatItRan` がこれを捕まえました。
	var st ManifestState
	tick.Run(ctx, observerName, func(context.Context) {
		st = Observe(binDir, advertisedVersion)
		// **1 周目も比べます。** 基準を取るだけにすると、api が止まっている間の
		// 差し替えが記録から落ちます（この環境ではデプロイのたびに止まります）。
		// 前回値は ContentSink から読み直すので、1 周目でも比較できます。
		if tracker != nil {
			tracker.ApplyState(ctx, st)
		}
	})
	last := st.Deliverable()
	// 前回までに観測した実体。比較の規則は contentWatch.observe にあります。
	var cw contentWatch
	cw.observe(st)
	// 変種の名前負け。**1 周目から出します** —— 起動した時点で既に名前負けして
	// いるのが普通の入り方なので（実測 2026-10-28 は 2 か月その状態でした）、
	// 「変わっていないから黙る」にすると永久に出ません（variantWatch.changed）。
	var vw variantWatch
	reportVariantChanges(vw.changed(st.Variants), binDir)

	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			// **`tick.Run` はこの関数の中に直接置きます。**
			// `TestEveryPeriodicWorkerRecordsThatItRan` は関数本体の AST を
			// 見るので、別の関数へ切り出すと「包んでいない」と判定されます。
			// 検査の都合に見えますが、**読む人にとっても同じ**です ——
			// 周期の合図（ticker）と、回ったことの記録は、同じ場所にある方が
			// 追えます。
			var now ManifestState
			tick.Run(ctx, observerName, func(context.Context) {
				now = Observe(binDir, advertisedVersion)
				if tracker != nil {
					tracker.ApplyState(ctx, now)
				}
			})
			// ★**版が同じまま中身が入れ替わった**（詳細は reportSwapped）。
			reportSwapped(binDir, now.ManifestVersion, cw.observe(now))
			// 変種の名前負けは、状態が変わった変種だけを書きます（直った・
			// 無くなったも書きます。片方しか書かないと時刻を読み違えます）。
			reportVariantChanges(vw.changed(now.Variants), binDir)

			if ok := now.Deliverable(); ok != last {
				if ok {
					slog.Info("エージェントの配布が復旧しました（署名済みマニフェストが揃いました）",
						"version", now.ManifestVersion)
				} else {
					// 起動時と同じ文言（NotDeliverableMsg）。1 つの grep で両方拾える。
					ReportDeliverability(now, binDir, nil)
				}
				last = ok
			}
		}
	}
}

// observerName は tick に残す名前です。**「配布できない」で Fail は呼びません。**
// それはこのワーカーの仕事が失敗したのではなく、**測った結果**です。ここで Fail を
// 呼ぶと edr_scheduler_last_success_timestamp_seconds が止まり、
// 「観測が動いていない」と「観測した結果が悪い」が混ざります。後者を運ぶのは
// edr_agent_manifest_deliverable の役目です。
const observerName = "agent_manifest_observer"
