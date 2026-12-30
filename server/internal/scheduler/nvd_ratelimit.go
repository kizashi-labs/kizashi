package scheduler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/edr-platform/server/internal/metrics"
)

// NVD のレート制限は「この回が仕事を終えられなかった」ではありません。
//
// `cpe_sync` と `cve_catalog_sync` は NVD のレート枠を共有していて、
// **API キーが無い構成では 429 が毎周回出ることが設計どおり**です
// （`cpe_sync.go` の nvdInterval / maxPerRun の注記を参照）。引けなかった
// ぶんは次の周回に持ち越され、ログにも「次回に持ち越し」として出ます。
//
// それを `fail()` で上げると、`tick.Run` は 1 件でも失敗した回を
// まるごと「成功しなかった回」として扱う（`internal/tick/tick.go`）ので、
// **`edr_scheduler_last_success_timestamp_seconds` が原理的に二度と
// 進みません**。実測 (2026-09-11, 検証EC2): 12 件中 3 件の CVE を実際に
// 取り込んだ回でも last_success は api 起動時のまま止まり、
// `EDRSchedulerRunningWithoutSucceeding` が両ワーカーで鳴り続けていました。
// **ワーカーは仕事をしていて、指標の側が間違っていました。**
//
// なので 429 だけは `metrics.BackgroundFailed` に回します。件数は
// `edr_background_failures_total` に残るので消えはしません。答える問いが
// 「この部品が失敗した」であって「この回が終えられなかった」ではない、
// という区別です（`heartbeat.go` の 3 綴りの注記と同じ線引き）。
//
// **429 以外は今まで通り `fail()` です。** NVD の 500 やネットワーク断は
// 設計どおり起きるものではなく、区別を失うと本物の障害が見えなくなります。
var errNVDRateLimited = errors.New("NVD のレート制限 (HTTP 429)")

// nvdHTTPError は NVD が 200 以外を返したときの error を作ります。
// 429 のときだけ errNVDRateLimited を包むので、呼び出し側は
// `errors.Is` で「持ち越してよい失敗」を見分けられます。
func nvdHTTPError(status int) error {
	if status == http.StatusTooManyRequests {
		return fmt.Errorf("HTTP %d: %w", status, errNVDRateLimited)
	}
	return fmt.Errorf("HTTP %d", status)
}

// reportNVDItemFailure は、1 件引けなかったことを報告して、それが
// 「次の周回に持ち越してよい失敗」だったかを返します。
//
// **2 つのワーカーで同じ分岐を書かないための関数です。** 片方だけ直すと、
// 同じ指標の同じ壊れ方が片側に残ります。
//
// **持ち越しに `metrics.BackgroundFailed` は使いません。**
// `internal/tick` のゲートが、回の中からあれを呼ぶことを禁じています ——
// 「失敗は数えられるのに、その回は成功として刻まれる」形を作るからです。
// ここで欲しいのはそれとは別の事実（**絞られて次に回した**）なので、
// 別の counter に出します。ゲートの言い分の方が正しく、持ち越しは
// そもそも失敗ではありません。
func reportNVDItemFailure(ctx context.Context, scheduler string, err error, msg string, args ...any) bool {
	if errors.Is(err, errNVDRateLimited) {
		// ログは今まで通り出す。**黙らせるのが目的ではありません。**
		// 変えるのは、この回を落とすかどうかだけです。
		slog.Warn(msg, append(args, "scheduler", scheduler, "error", err,
			"扱い", "次の周回に持ち越し")...)
		metrics.SchedulerDeferred.WithLabelValues(scheduler).Inc()
		return true
	}
	fail(ctx, err, msg, args...)
	return false
}
