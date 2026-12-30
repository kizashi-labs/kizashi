// auth_report_test.go — 購読の定期報告が「真因と案内」を一致させているか。
// auth_report.go と同じくビルドタグ無しで、Linux の CI でも走る。

package windows

import (
	"strings"
	"testing"
	"time"
)

const reportInterval = 5 * time.Minute

// pastNoEventGrace は「起動から十分に経った」側。猶予そのものを測る試験は
// auth_report_grace_test.go にある。
const pastNoEventGrace = 2 * time.Hour

// attrValue は slog の可変長属性から値を引く。
func attrValue(t *testing.T, attrs []any, key string) any {
	t.Helper()
	for i := 0; i+1 < len(attrs); i += 2 {
		if k, ok := attrs[i].(string); ok && k == key {
			return attrs[i+1]
		}
	}
	t.Fatalf("属性 %q がありません: %v", key, attrs)
	return nil
}

// 本題。**イベントが届いているときに監査ポリシを疑わせてはならない。**
//
// 2026-10-08、検証端末 ENDPOINT-01 のログに同じ警告が 49 件 (旧配置では 4,142 件)
// 並んでいた。最後の 1 行の内訳は「レンダリング失敗 0 / パース失敗 4」で、
// 文面は「監査ポリシ(Logon: Success and Failure)を確認してください」。
// 実際には 4 件とも SYSTEM のログオンを設計どおり捨てただけであり、
// 監査ポリシは動いていた。**警告を読んだ人が、動いているものを調べに行く。**
func TestEventsArrivingDoesNotBlameAuditPolicy(t *testing.T) {
	// 5 分間に 4 件取得し、4 件とも収集対象外として除外。配送は 0。
	iv := authDrainCounts{received: 4, filtered: 4}
	rep := buildAuthReport(authReportSubscription, iv, iv, reportInterval, pastNoEventGrace)

	if !rep.Warn {
		t.Fatal("配送 0 は黙ってはいけません")
	}
	if strings.Contains(rep.Msg, "監査ポリシ") && !strings.Contains(rep.Msg, "監査ポリシの問題ではありません") {
		t.Errorf("イベントは取得できているのに監査ポリシを疑わせています: %q", rep.Msg)
	}
	if strings.Contains(rep.Msg, "Logon: Success and Failure") {
		t.Errorf("auditpol を案内してはいけません。取得はできています: %q", rep.Msg)
	}
	if strings.Contains(rep.Msg, "取得できていません") {
		t.Errorf("4 件取得しているのに「取得できていません」と言っています: %q", rep.Msg)
	}
	// 除外は失敗ではないので、失敗の欄に入っていないこと。
	if got := attrValue(t, rep.Attrs, "XMLパース失敗"); got != uint64(0) {
		t.Errorf("意図的な除外がパース失敗に混ざっています: XMLパース失敗 = %v", got)
	}
	if got := attrValue(t, rep.Attrs, "対象外として除外"); got != uint64(4) {
		t.Errorf("除外 = %v, want 4", got)
	}
	if got := attrValue(t, rep.Attrs, "取得"); got != uint64(4) {
		t.Errorf("取得 = %v, want 4。これが 0 かどうかが切り分けの鍵です", got)
	}
}

// 逆側。**本当に 1 件も取れていないときは、監査ポリシを案内しなければならない。**
// これは この collector が出荷された形 (2026-08-05) であり、黙ってはいけない。
func TestNothingReceivedDoesBlameAuditPolicy(t *testing.T) {
	rep := buildAuthReport(authReportSubscription, authDrainCounts{}, authDrainCounts{}, reportInterval, pastNoEventGrace)

	if !rep.Warn {
		t.Fatal("1 件も取得できていない購読は黙ってはいけません")
	}
	if !strings.Contains(rep.Msg, "監査ポリシ") {
		t.Errorf("取得 0 なら監査ポリシを案内すべきです: %q", rep.Msg)
	}
	if !strings.Contains(rep.Msg, "T1110") {
		t.Errorf("T1110 が発火しないことを言うべきです: %q", rep.Msg)
	}
}

// 取りこぼしは**その期間に起きたときだけ**言う。累計で判定していたため、
// 一度 renderFail が立つと以後ずっと毎 5 分警告が出ていた。
func TestPastLossDoesNotWarnForever(t *testing.T) {
	total := authDrainCounts{received: 1000, delivered: 999, renderFail: 1}
	quiet := authDrainCounts{received: 10, delivered: 10}

	if rep := buildAuthReport(authReportSubscription, quiet, total, reportInterval, pastNoEventGrace); rep.Warn {
		t.Errorf("取りこぼしは過去のものです。鳴り続けてはいけません: %q", rep.Msg)
	}

	// 同じ期間に起きたなら鳴る。
	now := authDrainCounts{received: 10, delivered: 9, renderFail: 1}
	rep := buildAuthReport(authReportSubscription, now, total, reportInterval, pastNoEventGrace)
	if !rep.Warn {
		t.Fatal("その期間の取りこぼしは報告すべきです")
	}
	if got := attrValue(t, rep.Attrs, "レンダリング失敗"); got != uint64(1) {
		t.Errorf("レンダリング失敗 = %v, want 1 (累計ではなく期間の数)", got)
	}
}

// 一度でも配送できた購読を「1 件も配送されていません」と言ってはいけない。
func TestHealthySubscriptionIsQuiet(t *testing.T) {
	c := authDrainCounts{received: 100, delivered: 60, filtered: 40}
	if rep := buildAuthReport(authReportSubscription, c, c, reportInterval, pastNoEventGrace); rep.Warn {
		t.Errorf("正常な購読が警告を出しています: %q %v", rep.Msg, rep.Attrs)
	}
}

// add は drain 1 回分を累計と期間の両方に足す。**この 2 本が同じ数字になって
// しまうと、報告は「期間の数」と言いながら累計を出す。** それが修正前の形
// だった (一度 renderFail が立つと以後ずっと鳴り続けた) ので、累積の意味を
// ここで押さえる。
//
// なお add の呼び出し元は auth_collector.go (windows タグ配下) にしか無く、
// Linux の既定ビルドからは見えない。staticcheck が U1000 で落とすのは
// そのためで、この検査はその穴も同時に埋めている。
func TestAddAccumulatesIntervalAndTotalSeparately(t *testing.T) {
	var total, interval authDrainCounts

	pass := authDrainCounts{received: 3, delivered: 1, renderFail: 1, filtered: 1}
	total.add(pass)
	interval.add(pass)

	// 1 回目の報告。期間 = 累計。
	if interval != pass || total != pass {
		t.Fatalf("1 回目: interval=%+v total=%+v, want %+v", interval, total, pass)
	}

	// 報告したら期間だけ畳む。累計は残る——ここが分かれ目。
	interval = authDrainCounts{}

	next := authDrainCounts{received: 2, delivered: 2}
	total.add(next)
	interval.add(next)

	if interval != next {
		t.Errorf("interval = %+v, want %+v (前の期間を持ち越してはいけません)", interval, next)
	}
	wantTotal := authDrainCounts{received: 5, delivered: 3, renderFail: 1, filtered: 1}
	if total != wantTotal {
		t.Errorf("total = %+v, want %+v", total, wantTotal)
	}

	// その期間に取りこぼしが無いので、過去の renderFail=1 では鳴らない。
	if rep := buildAuthReport(authReportSubscription, interval, total, reportInterval, pastNoEventGrace); rep.Warn {
		t.Errorf("過去の取りこぼしで鳴っています: %q", rep.Msg)
	}
}

// 数字は「経過」と同じ期間のものであること。累計を並べると、いつの
// 取りこぼしを見ているのか分からなくなる。
func TestNumbersMatchTheStatedElapsed(t *testing.T) {
	iv := authDrainCounts{received: 4, filtered: 4}
	total := authDrainCounts{received: 4000, filtered: 4000}

	rep := buildAuthReport(authReportSubscription, iv, total, reportInterval, pastNoEventGrace)
	if got := attrValue(t, rep.Attrs, "経過"); got != "5m0s" {
		t.Errorf("経過 = %v", got)
	}
	if got := attrValue(t, rep.Attrs, "取得"); got != uint64(4) {
		t.Errorf("取得 = %v, want 4 (経過 5m0s の数。累計 4000 ではない)", got)
	}
}
