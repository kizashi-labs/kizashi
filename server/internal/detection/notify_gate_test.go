package detection

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/dedup"
	"github.com/edr-platform/server/internal/notification"
)

// fakeClock は窓の境目を確かめるための時計。
type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newClockedGate() (*notifyGate, *fakeClock) {
	c := &fakeClock{t: time.Date(2026, 10, 1, 3, 53, 21, 0, time.UTC)}
	return newNotifyGate(c.now), c
}

const incidentAgent = "11111111-0000-4000-8000-000000000001"

// tamperParams は 2026-10-01 の「EDR Agent Binary Modified」と同じ形。
// db が true なら DB ルール側（題に " (DB)" が付く）。
func tamperParams(db bool, eventID string) insertAlertParams {
	title := "[Sigma] EDR Agent Binary Modified"
	if db {
		title += " (DB)"
	}
	return insertAlertParams{
		Source: AlertSourceSigma, AgentID: incidentAgent, Hostname: "rhel-01",
		RuleName: strings.TrimPrefix(title, "[Sigma] "), Severity: 10, Title: title,
		Status: "open", MITRETech: "T1562.001", EventIDs: []string{eventID},
	}
}

// **2026-10-01 03:53〜03:55Z の再現: 8 件のアラートが 1 通 + 続報 1 通になること。**
//
// エージェント再起動 4 回 × 組み込み / DB ルール。実測では Slack に 8 通
// 届き、そのうち 7 件は dedup が d540082d に統合していました。
func TestTheRestartBurstNotifiesOnceAndCountsTheRest(t *testing.T) {
	g, clock := newClockedGate()

	sent := 0
	for i, ev := range []string{"ev-1", "ev-2", "ev-3", "ev-4"} {
		if i > 0 {
			clock.advance(40 * time.Second)
		}
		if g.admit("builtin-"+ev, tamperParams(false, ev)) {
			sent++
		}
		if g.admit("db-"+ev, tamperParams(true, ev)) {
			sent++
		}
	}
	if sent != 1 {
		t.Fatalf("その場で送ったのが %d 件（want 1）。**dedup は 8 件を 1 件に統合します**", sent)
	}

	got := g.drain()
	if len(got) != 1 {
		t.Fatalf("続報が %d 通（want 1）: %+v", len(got), got)
	}
	f := got[0]
	if f.AnchorID != "builtin-ev-1" {
		t.Errorf("続報のリンク先 = %s（want 最初に送った builtin-ev-1）", f.AnchorID)
	}
	if f.Count != 7 {
		t.Errorf("畳んだ数 = %d（want 7）。**数を捨てると、4 回落ちたのか 1 回なのかが消えます**", f.Count)
	}
	if f.Events != 4 {
		t.Errorf("別イベント = %d（want 4）。双子は同じイベントなので、再起動の回数が出るはずです", f.Events)
	}
	if f.Severity != 10 {
		t.Errorf("続報の重大度 = %d（want 10）", f.Severity)
	}

	// 一度出した数は二度出さない。
	if again := g.drain(); len(again) != 0 {
		t.Errorf("同じ続報を 2 回出しています: %+v", again)
	}
}

// **組み込みと DB ルールの双子は、MITRE タグが無くても 1 通になること。**
//
// タグがあれば technique の鍵でも畳めます。タグが無いと dedup も統合できない
// ので、"(DB)" を外した題の鍵だけが頼りです。
func TestTwinRulesWithoutATechniqueNotifyOnce(t *testing.T) {
	g, _ := newClockedGate()
	builtin := tamperParams(false, "ev-1")
	twin := tamperParams(true, "ev-1")
	builtin.MITRETech, twin.MITRETech = "", ""

	if !g.admit("a", builtin) {
		t.Fatal("初回が送られていません")
	}
	if g.admit("b", twin) {
		t.Error("\"(DB)\" の双子も送っています。同じイベントに 2 通届きます")
	}
}

// **critical の初回は待たせないこと。** 間引くのは 2 件目以降だけ。
func TestTheFirstCriticalIsNeverHeld(t *testing.T) {
	g, clock := newClockedGate()

	// 同じ端末で、別のルールが先に（技法違いで）鳴っていても関係ない。
	other := tamperParams(false, "ev-0")
	other.Title, other.MITRETech, other.Severity = "[Sigma] Unrelated", "T1059", 10
	g.admit("other", other)

	clock.advance(time.Second)
	if !g.admit("first", tamperParams(false, "ev-1")) {
		t.Fatal("**群の最初の critical を畳んでいます。** 初回は必ずその場で送ること")
	}
}

// **後続でも、群でまだ送っていない高い重大度なら、その場で送ること。**
//
// 初回が重大度 6 なら、MinSeverity 8 のチャンネルにはまだ何も届いていません。
// 同じ技法で critical が続いたとき、それを続報に回すと critical の初回を
// 群の窓が閉じるまで（最長 1 時間）待たせることになります。
func TestAHigherSeverityFollowerIsSentAtOnce(t *testing.T) {
	g, clock := newClockedGate()
	low := tamperParams(false, "ev-1")
	low.Title, low.Severity = "[Sigma] Agent Config Touched", 6
	if !g.admit("low", low) {
		t.Fatal("初回が送られていません")
	}

	clock.advance(30 * time.Second)
	if !g.admit("crit", tamperParams(false, "ev-2")) {
		t.Fatal("**同じ技法の critical を続報に回しています。** まだどこにも送っていない重大度です")
	}

	// 同じ重大度の 2 件目は畳む。
	clock.advance(30 * time.Second)
	if g.admit("crit-2", tamperParams(false, "ev-3")) {
		t.Error("送り済みの重大度の 2 件目まで送っています")
	}
	got := g.drain()
	if len(got) != 1 || got[0].AnchorID != "crit" {
		t.Errorf("続報のリンク先は、送った中で最も重大な crit であること: %+v", got)
	}
}

// **窓は dedup と同じ幅であること。** 窓を過ぎた繰り返しは、新しい群として送る。
func TestTheWindowsAreTheDedupWindows(t *testing.T) {
	t.Run("title の窓", func(t *testing.T) {
		g, clock := newClockedGate()
		p := tamperParams(false, "ev-1")
		p.MITRETech = ""
		g.admit("a", p)

		clock.advance(dedup.TitleWindow - time.Second)
		if g.admit("b", p) {
			t.Error("窓の中の繰り返しを送っています")
		}
		clock.advance(2 * time.Second)
		if !g.admit("c", p) {
			t.Errorf("%s を過ぎた繰り返しを畳んでいます。dedup はもう同じ群にしません", dedup.TitleWindow)
		}
	})

	t.Run("technique の窓", func(t *testing.T) {
		g, clock := newClockedGate()
		a := tamperParams(false, "ev-1")
		b := tamperParams(false, "ev-2")
		b.Title = "[Sigma] EDR Agent Service Stopped" // 題は違い、技法だけ同じ
		g.admit("a", a)

		clock.advance(dedup.TechniqueWindow - time.Second)
		if g.admit("b", b) {
			t.Error("技法の窓の中の別題を送っています。dedup は統合します")
		}

		g2, clock2 := newClockedGate()
		g2.admit("a", a)
		clock2.advance(dedup.TechniqueWindow + time.Second)
		if !g2.admit("b", b) {
			t.Errorf("技法の窓 %s を過ぎた別題を畳んでいます", dedup.TechniqueWindow)
		}
	})
}

// **エージェントの無いアラートは間引かないこと。** 鍵にテナントが入らない
// ので、畳むと別テナントの同名アラートを巻き込みます。
func TestAlertsWithoutAnAgentAreNeverFolded(t *testing.T) {
	g, _ := newClockedGate()
	p := tamperParams(false, "")
	p.AgentID = ""
	for i := 0; i < 3; i++ {
		if !g.admit("x", p) {
			t.Fatalf("%d 件目を畳んでいます", i+1)
		}
	}
}

// **別の端末は別の群であること。**
func TestDifferentAgentsAreDifferentGroups(t *testing.T) {
	g, _ := newClockedGate()
	a := tamperParams(false, "ev-1")
	b := tamperParams(false, "ev-2")
	b.AgentID = "99999999-0000-4000-8000-000000000002"
	g.admit("a", a)
	if !g.admit("b", b) {
		t.Error("別の端末の初回を畳んでいます")
	}
}

// **用の済んだ群は捨てること。** 捨てないと端末×ルールの数だけ溜まり続ける。
// ただし続報を送る前には捨てない。
func TestDrainForgetsExpiredGroupsOnlyAfterReporting(t *testing.T) {
	g, clock := newClockedGate()
	g.admit("a", tamperParams(false, "ev-1"))
	g.admit("b", tamperParams(false, "ev-2"))

	clock.advance(dedup.TitleWindow + time.Minute)
	if got := g.drain(); len(got) != 1 || got[0].Count != 1 {
		t.Fatalf("窓が切れた群の続報を落としています: %+v", got)
	}
	if len(g.keys) != 0 || len(g.groups) != 0 {
		t.Errorf("切れた鍵 %d / 群 %d が残っています", len(g.keys), len(g.groups))
	}
}

// **続報は件名で見分けられ、数と回数を持つこと。**
//
// notification_history の subject はこの件名です。統計（duplicate の割合）と
// 見積もりスクリプトは頭の印で続報を数えます。
func TestTheSummaryCarriesTheCount(t *testing.T) {
	n := notifyFolded{
		AnchorID: "d540082d", Title: "[Sigma] EDR Agent Binary Modified", Severity: 10,
		Count: 7, Events: 4, LastID: "z",
		FirstAt: time.Date(2026, 10, 1, 3, 53, 21, 0, time.UTC),
		LastAt:  time.Date(2026, 10, 1, 3, 55, 23, 0, time.UTC),
	}.notification()
	if n.AlertID != "d540082d" {
		t.Errorf("リンク先 = %s", n.AlertID)
	}
	if !strings.HasPrefix(n.Title, notifyFoldedPrefix) || !strings.Contains(n.Title, "さらに 7 件") {
		t.Errorf("件名 = %q", n.Title)
	}
	if !strings.Contains(n.Summary, "別イベント 4 回") {
		t.Errorf("本文に回数がありません: %q", n.Summary)
	}
}

// **パイプラインを通しても、2 件目は送らず、続報で数が届くこと。**
func TestThePipelineFoldsAndThenReports(t *testing.T) {
	spy := newRecordingNotifier()
	g, _ := newClockedGate()
	p := &AlertPipeline{notifier: spy, notifyGate: g}

	p.notifyAlertCreated("first", tamperParams(false, "ev-1"))
	if got := spy.wait(t); got.AlertID != "first" {
		t.Fatalf("初回が届いていません: %+v", got)
	}
	p.notifyAlertCreated("twin", tamperParams(true, "ev-1"))
	spy.silentFor(t, 200*time.Millisecond)

	p.flushNotifySummaries(t.Context())
	var got *notification.AlertNotification
	select {
	case got = <-spy.got:
	default:
		t.Fatal("続報が送られていません")
	}
	if got.AlertID != "first" || !strings.Contains(got.Title, "さらに 1 件") {
		t.Errorf("続報 = %+v", got)
	}
}

// **本番の組み立てで間引きと続報が繋がっていること。**
//
// 口を作っても繋がなければ振る舞いは変わらない —— SetNotifier が外れていた
// のと同じ形（alert_pipeline_notify.go）。テストは &AlertPipeline{} を直に
// 組むので、ここを見ないと外れても全部緑のままです。
func TestTheGateIsWiredInProduction(t *testing.T) {
	gate := NewAlertPipeline(nil, nil).notifyGate
	if gate == nil {
		t.Fatal("NewAlertPipeline が notifyGate を持たせていません。重複がまた全件送られます")
	}
	if !gate.summaryAtClose {
		t.Error("本番の続報が 5 分ごとになっています。実データでは 5 分ごとだと " +
			"-5.4%、窓が閉じたときなら -19.5% でした（notifyGate の注記）")
	}

	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "alert_pipeline.go", nil, 0)
	if err != nil {
		t.Fatalf("alert_pipeline.go を解析できません: %v", err)
	}
	found := false
	ast.Inspect(f, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "Start" {
			return true
		}
		ast.Inspect(fn, func(m ast.Node) bool {
			if sel, ok := m.(*ast.SelectorExpr); ok && sel.Sel.Name == "runNotifySummaries" {
				found = true
			}
			return true
		})
		return false
	})
	if !found {
		t.Error("Start が runNotifySummaries を起動していません。**畳んだ数がどこにも届かず、" +
			"2 件目以降が黙って消えます**")
	}
}

// **窓の終わりで出す方式では、群が開いているあいだは続報を出さないこと。**
// 閉じたら、それまでの数を 1 通で出す。
func TestSummaryAtCloseWaitsForTheWindowToClose(t *testing.T) {
	g, clock := newClockedGate()
	g.summaryAtClose = true
	p := tamperParams(false, "ev-1")
	p.MITRETech = ""
	g.admit("a", p)
	clock.advance(20 * time.Minute)
	g.admit("b", p)

	clock.advance(5 * time.Minute)
	if got := g.drain(); len(got) != 0 {
		t.Fatalf("群が開いているのに続報を出しています: %+v", got)
	}
	clock.advance(20 * time.Minute)
	g.admit("c", p)

	clock.advance(dedup.TitleWindow)
	got := g.drain()
	if len(got) != 1 || got[0].Count != 2 {
		t.Fatalf("閉じた群の続報 = %+v、want 1 通（2 件）", got)
	}
	if len(g.groups) != 0 {
		t.Errorf("出し終えた群が残っています")
	}
}

// 1 つのイベントに WMI 系の 5 ルールが当たっても、通知は初回の 1 通（と、
// 重大度が上がったときの 1 通）で、残りは続報に畳む（2026-10-21、
// Windows の WmiPrvSE → powershell。以前は 5 通）。別のイベントは別に送る。
func TestRulesOnTheSameEventNotifyOnce(t *testing.T) {
	g, _ := newClockedGate()
	wmi := func(title string, sev int, tech, ev string) insertAlertParams {
		return insertAlertParams{
			Source: AlertSourceSigma, AgentID: incidentAgent, Hostname: "WIN-ENDPOINT-02",
			RuleName: title, Severity: sev, Title: "[Sigma] " + title,
			Status: "open", MITRETech: tech, EventIDs: []string{ev},
		}
	}
	order := []insertAlertParams{
		wmi("WMI Spawning Command Shell", 8, "T1021.006", "ev-wmi-1"),
		wmi("WMI Remote Command Execution", 8, "T1021.006", "ev-wmi-1"),
		wmi("WMI Remote Execution", 7, "T1047", "ev-wmi-1"),
		wmi("WmiPrvSE Spawned A Process", 5, "", "ev-wmi-1"),
		wmi("Potential WMI Lateral Movement WmiPrvSE Spawned PowerShell", 5, "T1047", "ev-wmi-1"),
	}
	sent := 0
	for i, p := range order {
		if g.admit("a"+string(rune('0'+i)), p) {
			sent++
		}
	}
	if sent != 1 {
		t.Fatalf("同じイベントの 5 ルールで %d 通送りました。want 1（最も重い初回だけ）", sent)
	}
	if !g.admit("other2", wmi("Some Unrelated Rule", 5, "", "ev-unrelated")) {
		t.Fatal("別のイベントの別のルールまで畳みました")
	}
}
