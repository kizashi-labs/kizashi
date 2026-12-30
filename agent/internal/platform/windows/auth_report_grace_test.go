// auth_report_grace_test.go — 「1 件も取得できていません」を言い出すまでの猶予。
// auth_report.go と同じくビルドタグ無しで、Linux の CI でも走る。
//
// 実測 (2026-11-13, WIN-ENDPOINT-02): Security ログの 4624/4672 は 168 時間の
// 168 個すべての時間帯に在り (直近 1 時間でも 3 件ずつ)、監査ポリシも
// Logon: Success and Failure だった。それでも agent.log にはこの警告が 40 回
// 出ていて、**いずれも再起動の直後に 2〜5 件ずつ、最初のイベントが届くと
// 止んでいた**。分岐が起動からの累計で決まる以上、猶予が無ければ必ずこうなる。
// 正しい設定を疑わせる警告は、黙っているのと同じくらい人を誤らせる。

package windows

import (
	"strings"
	"testing"
	"time"
)

// 起動直後に 5 分の窓が空でも、監査ポリシを疑わせない。
func TestNoEventWarningWaitsForGrace(t *testing.T) {
	for _, mode := range []authReportMode{authReportPolling, authReportSubscription} {
		rep := buildAuthReport(mode, authDrainCounts{}, authDrainCounts{}, reportInterval, reportInterval)
		if rep.Warn {
			t.Errorf("起動 5 分で警告を出しています (mode=%d): %q", mode, rep.Msg)
		}
	}
}

// 猶予を過ぎてもまだ 1 件も取れていなければ、今までどおり言う。
// ここを黙らせると 2026-07-26 の「24 時間で 0 件」に戻る。
func TestNoEventWarningFiresAfterGrace(t *testing.T) {
	rep := buildAuthReport(authReportPolling, authDrainCounts{}, authDrainCounts{}, reportInterval, authNoEventGrace)
	if !rep.Warn {
		t.Fatal("猶予を過ぎて 1 件も取れていないのに黙っています")
	}
	if !strings.Contains(rep.Msg, "監査ポリシ") {
		t.Errorf("監査ポリシを案内すべきです: %q", rep.Msg)
	}
	// 読む人が「起動直後だからか」を自分で判断できるように、経過を添える。
	if attrValue(t, rep.Attrs, "起動から") == nil {
		t.Error("起動からの経過が属性にありません")
	}
}

// 猶予は、取りこぼしの報告まで止めない。こちらは最初の 5 分から出す。
func TestGraceDoesNotSilenceDropReports(t *testing.T) {
	c := authDrainCounts{received: 10, delivered: 9, parseFail: 1}
	rep := buildAuthReport(authReportSubscription, c, c, reportInterval, time.Minute)
	if !rep.Warn {
		t.Fatal("起動直後の取りこぼしが報告されていません")
	}
	if strings.Contains(rep.Msg, "監査ポリシ") {
		t.Errorf("取りこぼしの報告が監査ポリシを案内しています: %q", rep.Msg)
	}
}

// authReporter が起動時刻を持ち、due に渡していること。
// buildAuthReport だけを直しても、呼び出し側が報告間隔を渡していたら元に戻る。
func TestReporterPassesAgeNotInterval(t *testing.T) {
	start := time.Now()
	r := newAuthReporter(authReportPolling, start)

	if rep := r.due(start.Add(reportInterval)); rep.Warn {
		t.Errorf("起動 5 分の報告が警告になっています: %q", rep.Msg)
	}
	if rep := r.due(start.Add(authNoEventGrace)); !rep.Warn {
		t.Error("猶予を過ぎた報告が警告になっていません")
	}
}
