package detection

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/notification"

	"github.com/edr-platform/server/internal/srcscan"
)

type alertNotifierSpy struct {
	got chan *notification.AlertNotification
}

func newRecordingNotifier() *alertNotifierSpy {
	return &alertNotifierSpy{got: make(chan *notification.AlertNotification, 4)}
}

func (r *alertNotifierSpy) Notify(_ context.Context, a *notification.AlertNotification) notification.NotifyResult {
	r.got <- a
	return notification.NotifyResult{Eligible: 1, Sent: 1}
}

// wait は送信を待つ。**goroutine なので、待たずに数えると常に 0 件になり、
// 「通知していない」を「通知した」と見誤ります**（逆も同じ）。
func (r *alertNotifierSpy) wait(t *testing.T) *notification.AlertNotification {
	t.Helper()
	select {
	case a := <-r.got:
		return a
	case <-time.After(2 * time.Second):
		t.Fatal("通知が呼ばれませんでした")
		return nil
	}
}

func (r *alertNotifierSpy) silentFor(t *testing.T, d time.Duration) {
	t.Helper()
	select {
	case a := <-r.got:
		t.Fatalf("通知すべきでないものを送っています: %+v", a)
	case <-time.After(d):
	}
}

// **アラートが通知されること。**
//
// 2026-09-06 の実測では、直近 24h の severity 8 以上のアラート 79 件に対し、
// 出た通知は 11 件でした。差は server-detect の Engine が作った少数のぶんで、
// **この AlertPipeline が作ったものは一通も送られていませんでした。**
func TestANewAlertIsHandedToTheNotifier(t *testing.T) {
	n := newRecordingNotifier()
	p := &AlertPipeline{notifier: n}

	p.notifyAlertCreated("alert-1", insertAlertParams{
		Severity: 9, Title: "ランサムウェアの疑い", Status: "open",
		Hostname: "web-01", RuleName: "T1486", Description: "暗号化の兆候",
	})

	got := n.wait(t)
	if got.AlertID != "alert-1" || got.Title != "ランサムウェアの疑い" {
		t.Errorf("中身が足りません: %+v", got)
	}
	if got.Severity != 9 || got.Hostname != "web-01" || got.RuleName != "T1486" {
		t.Errorf("中身が足りません: %+v", got)
	}
}

// **下限は server-detect と同じ値であること。**
//
// Engine は `alert.Severity >= 5` で判定します。ここが違うと、二つの
// サービスが同じアラートに対して違う判断をします。
func TestTheThresholdMatchesTheOtherService(t *testing.T) {
	if notifyAlertThreshold != 5 {
		t.Fatalf("下限 = %d。**server-detect の Engine は 5 です**（engine.go の "+
			"`e.notifier != nil && alert.Severity >= 5`）。片方だけ動かすと、"+
			"同じアラートに二つの判断が出ます", notifyAlertThreshold)
	}

	n := newRecordingNotifier()
	p := &AlertPipeline{notifier: n}
	p.notifyAlertCreated("low", insertAlertParams{Severity: 4, Title: "軽微"})
	n.silentFor(t, 300*time.Millisecond)

	p.notifyAlertCreated("at-floor", insertAlertParams{Severity: 5, Title: "境界"})
	if got := n.wait(t); got.AlertID != "at-floor" {
		t.Errorf("下限ちょうどが送られていません: %+v", got)
	}
}

// **送信先が無くても落ちないこと。** 差し込まない構成（テストなど）でも
// アラートの保存は成立します。
func TestNoNotifierIsNotACrash(t *testing.T) {
	p := &AlertPipeline{}
	p.notifyAlertCreated("x", insertAlertParams{Severity: 9, Title: "t"})
}

// ─── 結線が外れたら気づけるようにする ────────────────────────

// **`cmd/api` が `SetNotifier` を呼んでいること。**
//
// これが今回の欠陥そのものです。`AlertPipeline` 側に口を作っても、呼ぶ側が
// 繋がなければ**振る舞いは何も変わりません** —— しかもアラートは普段どおり
// 画面に並ぶので、外れていること自体が見えません。抑制 (#647) でも、通知
// 履歴 (#1028) でも同じ外れ方をしています。
//
// 同じ理由で `SetCorrelationEngine` / `SetRemediationEngine` /
// `SetSuppressionMatcher` も一緒に見ています。**一つだけ見ていると、
// 次に外れるのは見ていない方です。**
func TestTheApiActuallyWiresThePipeline(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "cmd", "api", "main.go"))
	if err != nil {
		t.Fatalf("cmd/api/main.go を読めません: %v", err)
	}
	// 正の対照: そもそも pipeline を組んでいる file を見ていること。
	if !strings.Contains(srcscan.Code(src), "detection.NewAlertPipeline(") {
		t.Fatal("`detection.NewAlertPipeline(` が見当たりません。" +
			"**結線が消えたのではなく、見る場所を間違えている可能性があります**")
	}
	for _, call := range []string{
		"pipeline.SetNotifier(",
		"pipeline.SetCorrelationEngine(",
		"pipeline.SetRemediationEngine(",
		"pipeline.SetSuppressionMatcher(",
	} {
		if !strings.Contains(srcscan.Code(src), call) {
			t.Errorf("cmd/api/main.go が `%s` を呼んでいません。"+
				"**口はあるのに繋がっていない状態で、アラートは普段どおり"+
				"画面に並ぶため、外れていること自体が見えません**", call)
		}
	}
}

// **通知は絞りの内側にあること。**
//
// `insertAlert` は抑制ルールを見てから INSERT します。通知をその外側
// （呼び出し側）に置くと、**抑制したアラートまで送ってしまい、抑制ルールを
// 作った意味が消えます。** 送信の呼び出しが `insertAlert` の中に 1 つだけ
// あることを見ます。
func TestTheNotifyCallLivesInsideTheOneFunnel(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "alert_pipeline.go", nil, 0)
	if err != nil {
		t.Fatalf("alert_pipeline.go を解析できません: %v", err)
	}

	inside, outside := 0, 0
	ast.Inspect(f, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if !ok {
			return true
		}
		calls := 0
		ast.Inspect(fn, func(m ast.Node) bool {
			sel, ok := m.(*ast.SelectorExpr)
			if ok && sel.Sel.Name == "notifyAlertCreated" {
				calls++
			}
			return true
		})
		if fn.Name.Name == "insertAlert" {
			inside += calls
		} else {
			outside += calls
		}
		return false
	})

	if inside != 1 {
		t.Errorf("`insertAlert` の中の `notifyAlertCreated` が %d 回です（want 1）。"+
			"**0 なら誰も通知されず、2 以上なら同じアラートが重複して届きます**", inside)
	}
	if outside != 0 {
		t.Errorf("`insertAlert` の外から `notifyAlertCreated` を %d 回呼んでいます。"+
			"**抑制の判定は insertAlert の中にあるので、外から呼ぶと"+
			"抑制したアラートまで送ってしまいます**", outside)
	}
}
