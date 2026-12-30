package scheduler

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/tick"

	"github.com/edr-platform/server/internal/srcscan"
)

// **429 は「この回が終えられなかった」ではありません。**
//
// 実測 (2026-09-11, 検証EC2): `cpe_sync` と `cve_catalog_sync` は
// NVD のレート枠を共有していて、API キーが無い構成では 429 が毎周回
// 出ます。それを `fail()` で上げていたので、`tick.Run` が 1 件でも
// 失敗した回をまるごと成功扱いしない結果、
// `edr_scheduler_last_success_timestamp_seconds` が api 起動時のまま
// 8 時間止まり、`EDRSchedulerRunningWithoutSucceeding` が両方で
// 鳴り続けていました。**12 件中 3 件を実際に取り込んだ回でも、です。**

func TestNVDHTTPErrorMarksOnly429AsCarryOver(t *testing.T) {
	for _, c := range []struct {
		status    int
		carryOver bool
	}{
		{http.StatusTooManyRequests, true},
		{http.StatusInternalServerError, false},
		{http.StatusForbidden, false},
		{http.StatusNotFound, false},
	} {
		err := nvdHTTPError(c.status)
		if got := errors.Is(err, errNVDRateLimited); got != c.carryOver {
			t.Errorf("HTTP %d: 持ち越し扱い = %v, %v を期待。"+
				"**429 以外まで持ち越しにすると、NVD の本物の障害が"+
				"緑で通ります**", c.status, got, c.carryOver)
		}
		// 状態番号はログに残ること。包んだことで消えては困る。
		if !strings.Contains(err.Error(), http.StatusText(c.status)) &&
			!strings.Contains(err.Error(), "HTTP") {
			t.Errorf("HTTP %d: error に状態が残っていません: %v", c.status, err)
		}
	}
}

// reportNVDItemFailure が「この回」を落とすかどうかを、実際の回の記録で見ます。
// `tick.Failures` が 0 のままなら last_success は押されます。
func TestRateLimitedItemDoesNotFailTheRun(t *testing.T) {
	ctx := tick.WithState(context.Background())
	carried := reportNVDItemFailure(ctx, "test_cpe", nvdHTTPError(http.StatusTooManyRequests),
		"テスト: NVD へ照会できませんでした")
	if !carried {
		t.Error("429 が持ち越しと判定されていません")
	}
	if n := tick.Failures(ctx); n != 0 {
		t.Errorf("この回の記録 = %d 件, 0 件を期待。**429 でこの回を落とすと、"+
			"キーが無い構成では last_success が原理的に二度と進みません**", n)
	}
}

func TestNonRateLimitedItemFailsTheRun(t *testing.T) {
	ctx := tick.WithState(context.Background())
	carried := reportNVDItemFailure(ctx, "test_cpe", nvdHTTPError(http.StatusInternalServerError),
		"テスト: NVD へ照会できませんでした")
	if carried {
		t.Error("500 が持ち越しと判定されました。NVD の障害が見えなくなります")
	}
	if n := tick.Failures(ctx); n != 1 {
		t.Errorf("この回の記録 = %d 件, 1 件を期待。**429 以外まで持ち越しに"+
			"すると、この修正は指標を直したのではなく黙らせただけになります**", n)
	}
}

// **持ち越しが消えないこと。** この回を落とさない代わりに、絞られた件数は
// 残さなければなりません。両方黙ると、ただ警報を消しただけになります。
func TestDeferredWorkIsCounted(t *testing.T) {
	body, err := srcscan.ReadCode("nvd_ratelimit.go") // 注記を落とす（台帳 P4-22）
	if err != nil {
		t.Fatalf("nvd_ratelimit.go を読めません: %v", err)
	}
	for _, need := range []string{
		"metrics.SchedulerDeferred.WithLabelValues(scheduler).Inc()",
		"slog.Warn(",
	} {
		if !strings.Contains(body, need) {
			t.Errorf("持ち越しの経路に `%s` がありません。**この回を落とさない"+
				"以上、絞られたことは指標とログの両方に残さないと、"+
				"修正ではなく黙殺になります**", need)
		}
	}
}

// ── 全滅した回は今まで通り赤 ─────────────────────────────────────────
//
// 個別の 429 を持ち越しにしたので、**1 件も取れなかった回まで緑になる**
// 危険が新しく生まれました。両方のワーカーにその番人が要ります。
// ここが無くなると、NVD が完全に落ちている状態が成功として記録されます。
func TestBothWorkersFailTheRunWhenNothingGotThrough(t *testing.T) {
	for _, c := range []struct{ file, guard string }{
		{"cpe_sync.go", "queried == 0 && rateLimited > 0"},
		{"cve_catalog_sync.go", "fetched == 0 && rateLimited > 0"},
	} {
		body, err := srcscan.ReadCode(c.file) // 注記を落とす（台帳 P4-22）
		if err != nil {
			t.Fatalf("%s を読めません: %v", c.file, err)
		}
		if !strings.Contains(body, c.guard) {
			t.Errorf("%s に全滅の番人 (`%s`) がありません。**429 を持ち越しに"+
				"した以上、1 件も取れなかった回を落とすのはここだけです**",
				c.file, c.guard)
			continue
		}
		// 番人が `fail(` を呼んでいること。条件だけあって報告が無ければ同じこと。
		at := strings.Index(body, c.guard)
		tail := body[at:]
		if end := strings.Index(tail, "\n\t}\n"); end > 0 {
			tail = tail[:end]
		}
		if !strings.Contains(tail, "fail(ctx,") {
			t.Errorf("%s の全滅の番人が `fail(ctx, …)` を呼んでいません。"+
				"条件を書いても報告しなければ、外からは緑のままです", c.file)
		}
	}
}

// **429 を持ち越しにする分岐が 1 か所であること。**
// 片方のワーカーにだけ書くと、同じ指標の同じ壊れ方が片側に残ります。
func TestBothWorkersRouteThroughTheSharedDecision(t *testing.T) {
	for _, f := range []string{"cpe_sync.go", "cve_catalog_sync.go"} {
		body, err := srcscan.ReadCode(f) // 注記を落とす（台帳 P4-22）
		if err != nil {
			t.Fatalf("%s を読めません: %v", f, err)
		}
		if !strings.Contains(body, "reportNVDItemFailure(ctx,") {
			t.Errorf("%s が共有の判定を通っていません。分岐を書き写すと、"+
				"片方だけ直った状態が生まれます", f)
		}
		// **回の中から `metrics.BackgroundFailed` を呼ばないこと。**
		// `internal/tick` のゲートが禁じている形です（失敗は数えられるのに
		// その回は成功として刻まれる）。持ち越しは失敗ではないので、
		// SchedulerDeferred に出します。
		if strings.Contains(body, "metrics.BackgroundFailed(") {
			t.Errorf("%s が回の中から `metrics.BackgroundFailed` を呼んでいます。"+
				"持ち越しは失敗ではありません。`SchedulerDeferred` に出してください", f)
		}
	}
}
