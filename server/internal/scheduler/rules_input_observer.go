package scheduler

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/edr-platform/server/internal/detection"
	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/store"
)

// RulesInputObserver は、入力になるイベント種別が届いていない有効な Sigma
// ルールを定期的に数え、メトリクスにする（P1-22 項目 1・4）。
//
// ★**判定は以前から curate-analyze -inputs にあったが、誰も回していなかった。**
// 端末側の ETW の見張り（#1944）は「何も届かない」しか見ない。Kernel-File は
// 届いていたが NPFS を出さず、pipe_created は 8 か月ゼロ、sev 9・自動隔離の
// ルールが一度も発火しえなかった —— この「届いているのに何も送出しない」形を
// 捕まえるのはここだけである。
//
// CurateScheduler には載せない。あちらは SigmaHQ 同期が有効なとき
// （GITHUB_TOKEN / SIGMAHQ_SYNC_ENABLED）しか動かないので、同期を使わない
// 環境ではこの検査まで黙る。
type RulesInputObserver struct {
	db         detection.CurateDB
	interval   time.Duration
	windowDays int
}

// rulesWithoutInputWindowDays は「入力が届いていない」を測る窓。
// create_remote_thread は 2026-08-02 に黙ったが、7 日の窓なら 08-09 に赤になる。
const rulesWithoutInputWindowDays = 7

// NewRulesInputObserver は既定（6 時間ごと・窓 7 日）で作る。
func NewRulesInputObserver(db detection.CurateDB) *RulesInputObserver {
	return &RulesInputObserver{db: db, interval: 6 * time.Hour, windowDays: rulesWithoutInputWindowDays}
}

// Run は起動直後に 1 回測り、その後は周期で測る（再配備が周期より頻繁でも
// 一度も走らない、を避ける。startup_round_test.go）。
func (o *RulesInputObserver) Run(ctx context.Context) {
	if o.db == nil {
		slog.Warn("入力の来ないルールを数える DB がありません。この観測は動きません")
		return
	}
	register("rules_input_observer", o.interval)
	trackRun(ctx, "rules_input_observer", o.observe)
	ticker := time.NewTicker(o.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			trackRun(ctx, "rules_input_observer", o.observe)
		}
	}
}

// observe は 1 回測る。
//
// **読めなかったときは前の値を残さない。** 古い 0 が残ると「全部届いている」に
// 見える。系列を消し、鮮度（timestamp）を進めないので、警報側は
// 「測れていない」として鳴る（edr-alerts.yml の EDRRulesInputCheckStale）。
func (o *RulesInputObserver) observe(ctx context.Context) {
	// ★**全テナントを名乗る。** 集計の後ろの隙間は events（RLS のビュー）から
	// 読むので、名乗らない接続は 0 行を返し「補えていない」になる。
	cov, err := detection.RulesWithoutInput(store.WithSystemAccess(ctx), o.db, o.windowDays)
	metrics.DetectionRulesWithoutInput.Reset()
	if err != nil {
		fail(ctx, err, "入力の来ないルールを測れませんでした（系列は消しました）")
		return
	}
	grave := 0
	byCat := map[string]int{}
	var sample []string
	for _, r := range cov.Dead {
		byCat[r.Category]++
		if r.Grave() {
			grave++
			if len(sample) < 10 {
				sample = append(sample, fmt.Sprintf("sev%d %s(%s)", r.Severity, r.Name, r.Category))
			}
		}
	}
	for cat, n := range byCat {
		metrics.DetectionRulesWithoutInput.WithLabelValues(cat).Set(float64(n))
	}
	metrics.DetectionRulesWithoutInputGrave.Set(float64(grave))
	metrics.DetectionRulesInputCheckTimestamp.SetToCurrentTime()
	if len(cov.FromGapOnly) > 0 {
		// 集計にはまだ無く、events の補完でだけ見えた種別。集計の遅れが
		// 判定を誤らせていないことの記録。
		slog.Info("集計にはまだ無い種別を events で補いました",
			"types", strings.Join(cov.FromGapOnly, ","))
	}
	if len(cov.Dead) > 0 {
		slog.Warn("入力のイベント種別が届いていない有効ルールがあります（発火しえません）",
			"count", len(cov.Dead), "grave", grave, "window_days", o.windowDays,
			"exempt", len(cov.Exempt), "sample", strings.Join(sample, " | "))
	}
}
