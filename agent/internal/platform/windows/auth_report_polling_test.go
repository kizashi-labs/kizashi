// auth_report_polling_test.go — ポーリング経路 (既定) の定期報告。
// auth_report.go と同じくビルドタグ無しで、Linux の CI でも走る。
//
// 2026-10-08 の艦隊計測で、ENDPOINT-01 にだけこの警告が並び ENDPOINT-02 には 1 件も
// 無かった。**健全だったからではない。** ENDPOINT-02 は etwEnabled() が false の
// 既定どおりポーリング経路で動いていて、その経路には報告が 1 行も無かった。
// 「1 台の数字を艦隊の実態と読まない」を適用すると、黙っているほうが危ない。

package windows

import (
	"strings"
	"testing"
	"time"
)

// ポーリングで本当に 1 件も取れていないなら、監査ポリシを案内する。
// 2026-07-26 の「24 時間で認証イベント 0 件」はこの経路で起きて、
// 誰にも見えなかった。
func TestPollingNothingReceivedWarns(t *testing.T) {
	rep := buildAuthReport(authReportPolling, authDrainCounts{}, authDrainCounts{}, reportInterval, pastNoEventGrace)

	if !rep.Warn {
		t.Fatal("ポーリングで 1 件も取得できていないのに黙っています。これが 2026-07-26 の形です")
	}
	if !strings.Contains(rep.Msg, "監査ポリシ") {
		t.Errorf("取得 0 なら監査ポリシを案内すべきです: %q", rep.Msg)
	}
	if !strings.Contains(rep.Msg, "T1110") {
		t.Errorf("T1110 が発火しないことを言うべきです: %q", rep.Msg)
	}
	// 文面が「購読中」だと、ポーリングで動いている端末の運用者が
	// EDR_AGENT_ETW の設定を探しに行く。経路を取り違えさせてはならない。
	if strings.Contains(rep.Msg, "購読") {
		t.Errorf("ポーリング経路の警告が「購読」と言っています: %q", rep.Msg)
	}
}

// **ここが本題。** 全件が収集対象外なのは無人の Windows 端末では通常の状態で、
// ポーリングは艦隊の既定である。購読側と同じ情報行を出すと、無人機すべてで
// 5 分ごとに永久に出る——#1461 が直した「読むたびに人を誤らせる警告」を、
// 別の文面で作り直すことになる。
func TestPollingAllFilteredIsQuiet(t *testing.T) {
	c := authDrainCounts{received: 4, filtered: 4}
	rep := buildAuthReport(authReportPolling, c, c, reportInterval, pastNoEventGrace)
	if rep.Warn {
		t.Errorf("無人機で 5 分ごとに出る情報行です: %q %v", rep.Msg, rep.Attrs)
	}

	// 同じ数字でも購読側は出す (そちらは opt-in で、運用者が見ている)。
	if rep := buildAuthReport(authReportSubscription, c, c, reportInterval, pastNoEventGrace); !rep.Warn {
		t.Error("購読側の配送 0 の報告まで消えています")
	}
}

// 取りこぼしは経路に関係なく報告する。**これが本当の欠陥である。**
func TestPollingLossWarns(t *testing.T) {
	total := authDrainCounts{received: 100, delivered: 50, filtered: 48, parseFail: 2}
	iv := authDrainCounts{received: 10, delivered: 5, filtered: 3, parseFail: 2}

	rep := buildAuthReport(authReportPolling, iv, total, reportInterval, pastNoEventGrace)
	if !rep.Warn {
		t.Fatal("パース失敗はポーリングでも報告すべきです")
	}
	if got := attrValue(t, rep.Attrs, "XMLパース失敗"); got != uint64(2) {
		t.Errorf("XMLパース失敗 = %v, want 2", got)
	}
}

// 正常に配送できているポーリングは黙る。
func TestPollingHealthyIsQuiet(t *testing.T) {
	c := authDrainCounts{received: 100, delivered: 60, filtered: 40}
	if rep := buildAuthReport(authReportPolling, c, c, reportInterval, pastNoEventGrace); rep.Warn {
		t.Errorf("正常なポーリングが警告を出しています: %q %v", rep.Msg, rep.Attrs)
	}
}

// authReporter は間隔が来るまで黙り、来たら期間の集計だけを畳む。
//
// この間隔判定は以前 consumeSubscription の中にあり、ポーリング側に同じものを
// 書き足すときに写し違える余地があった。写しが 2 つあれば、片方だけ直った状態が
// CI からは見えない (auth_collector.go は Linux の CI から一度もコンパイルされない)。
func TestAuthReporterFoldsIntervalOnlyWhenItReports(t *testing.T) {
	start := time.Date(2026, 10, 11, 0, 0, 0, 0, time.UTC)
	r := newAuthReporter(authReportPolling, start)

	// 間隔前。1 件も取れていなくても、まだ鳴らない。
	if rep := r.due(start.Add(4 * time.Minute)); rep.Warn {
		t.Errorf("報告間隔の前に鳴っています: %q", rep.Msg)
	}

	r.add(authDrainCounts{received: 10, delivered: 4, filtered: 5, renderFail: 1})

	rep := r.due(start.Add(5 * time.Minute))
	if !rep.Warn {
		t.Fatal("取りこぼしがある期間が報告されていません")
	}
	if got := attrValue(t, rep.Attrs, "経過"); got != "5m0s" {
		t.Errorf("経過 = %v (間隔前の due で起点がずれていないこと)", got)
	}

	// 次の期間は取りこぼし無し。累計に残る renderFail=1 では鳴らない。
	r.add(authDrainCounts{received: 10, delivered: 10})
	if rep := r.due(start.Add(10 * time.Minute)); rep.Warn {
		t.Errorf("過去の取りこぼしで鳴り続けています: %q %v", rep.Msg, rep.Attrs)
	}

	wantTotal := authDrainCounts{received: 20, delivered: 14, filtered: 5, renderFail: 1}
	if r.total != wantTotal {
		t.Errorf("total = %+v, want %+v (累計は畳まない)", r.total, wantTotal)
	}
}

// 一度でも取得できたなら、その後 1 件も来ない期間があっても監査ポリシを
// 疑わせてはならない。分岐が累計で決まっていることの確認。
func TestAuthReporterDoesNotBlameAuditPolicyAfterFirstEvent(t *testing.T) {
	start := time.Date(2026, 10, 11, 0, 0, 0, 0, time.UTC)
	r := newAuthReporter(authReportPolling, start)

	r.add(authDrainCounts{received: 2, delivered: 2})
	r.due(start.Add(5 * time.Minute))

	// 以降は何も来ない期間。
	rep := r.due(start.Add(10 * time.Minute))
	if rep.Warn {
		t.Errorf("取得済みの端末に監査ポリシを疑わせています: %q", rep.Msg)
	}
}
