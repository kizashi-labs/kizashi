// auth_dedup_test.go — ポーリング経路の重複排除。ビルドタグ無しで Linux CI でも走る。

package windows

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
	"time"
)

// 本題。**同じ記録番号を二度送らない。**
//
// 2026-10-08、検証端末 ENDPOINT-02 が送った auth イベント 38,488 行のうち相異なる
// ものは 7 件だった。1 件のログオフが 23,498 回届いていた。窓が境界のイベントを
// 毎回ふたたび含むためで、10 秒ごとに永久に再送されていた。
func TestTheSameRecordIsDeliveredOnce(t *testing.T) {
	s := newAuthSeen()
	now := time.Now()

	if !s.shouldDeliver(4242, true, now) {
		t.Fatal("初回は送るべきです")
	}
	// 10 秒ごとのポーリングを 100 回。実機ではこれが 23,498 回続いた。
	for i := 1; i <= 100; i++ {
		at := now.Add(time.Duration(i) * 10 * time.Second)
		if s.shouldDeliver(4242, true, at) {
			t.Fatalf("%d 回目のポーリングで同じ記録を再送しました", i)
		}
	}
}

// 別の記録は通ること。重複排除が本物のイベントを止めては意味がない。
func TestDistinctRecordsAllPass(t *testing.T) {
	s := newAuthSeen()
	now := time.Now()
	for id := uint64(1); id <= 50; id++ {
		if !s.shouldDeliver(id, true, now) {
			t.Fatalf("記録 %d が止められました", id)
		}
	}
	if s.size() != 50 {
		t.Errorf("size = %d, want 50", s.size())
	}
}

// **記録番号が読めないイベントは送る。** 捨てるほうが悪い——重複は数が増える
// だけだが、欠落は T1110 が発火しない。
func TestUnknownRecordIDIsDeliveredNotDropped(t *testing.T) {
	s := newAuthSeen()
	now := time.Now()
	for i := 0; i < 5; i++ {
		if !s.shouldDeliver(0, false, now) {
			t.Fatal("記録番号が無いイベントを捨てています。T1110 の入力が欠けます")
		}
	}
}

// 保持期間を過ぎたものは落ちる。無人の端末で何日も動くので、際限なく
// 増えてはいけない。
func TestPruneDropsOldEntries(t *testing.T) {
	s := newAuthSeen()
	now := time.Now()
	s.shouldDeliver(1, true, now.Add(-authSeenRetention-time.Minute))
	s.shouldDeliver(2, true, now)

	s.prune(now)
	if s.size() != 1 {
		t.Fatalf("size = %d, want 1 (古い 1 件だけ落ちること)", s.size())
	}
	if s.shouldDeliver(2, true, now) {
		t.Error("保持期間内の記録が落とされました")
	}
}

// 保持期間はクエリの窓より長いこと。**短いと、落とした記録が再び窓に入って
// 再送が復活する。** 重複排除の前提そのもの。
func TestRetentionOutlivesTheQueryWindow(t *testing.T) {
	if authSeenRetention <= authQueryMaxWindow {
		t.Fatalf("保持 %v <= 窓 %v。落とした記録が再び窓に入ります",
			authSeenRetention, authQueryMaxWindow)
	}
}

// クエリの窓に上限が効くこと。lastSeen はイベントが来たときにしか進まないので、
// 無人の端末では窓が際限なく伸びる。実測では 10 秒ごとに 1.6 日分の Security
// ログを走査していた。
func TestQueryWindowIsCapped(t *testing.T) {
	// 2 日分を要求しても、上限で頭打ちになること。
	q := buildAuthQuery((48 * time.Hour).Milliseconds())
	want := fmt.Sprintf("timediff(@SystemTime) <= %d", authQueryMaxWindow.Milliseconds())
	if !strings.Contains(q, want) {
		t.Errorf("窓に上限が効いていません。\n got: %s\nwant contains: %s", q, want)
	}
	// 通常の窓はそのまま通ること。
	if q := buildAuthQuery(12000); !strings.Contains(q, "timediff(@SystemTime) <= 12000") {
		t.Errorf("通常の窓が変わっています: %s", q)
	}
}

// 記録番号が XML から読めること。これが読めなければ重複排除は効かない。
func TestAuthRecordIDIsExtracted(t *testing.T) {
	x := `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System><EventID>4625</EventID><EventRecordID>987654</EventRecordID>
  <TimeCreated SystemTime='2026-10-08T09:00:00.000000000Z'/></System>
  <EventData><Data Name='TargetUserName'>administrator</Data></EventData></Event>`
	evt, id, err := parseAuthEventRecord(x)
	if err != nil {
		t.Fatalf("parseAuthEventRecord: %v", err)
	}
	if id != 987654 {
		t.Errorf("recordID = %d, want 987654", id)
	}
	if evt.Action != "failed" {
		t.Errorf("Action = %q, want failed (記録番号を足しても変換は変わらないこと)", evt.Action)
	}
}

// 記録番号が無い XML では 0 を返すこと。呼び出し側は 0 を「不明」と読んで送る。
func TestAuthRecordIDAbsentIsZero(t *testing.T) {
	noID := `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System><EventID>4625</EventID>
  <TimeCreated SystemTime='2026-10-08T09:00:00.000000000Z'/></System>
  <EventData><Data Name='TargetUserName'>administrator</Data></EventData></Event>`
	if _, id, err := parseAuthEventRecord(noID); err != nil || id != 0 {
		t.Errorf("recordID = %d, err = %v; want 0, nil", id, err)
	}
}

// parseAuthEvent の形が変わっていないこと。17 箇所の既存検査が呼んでいる。
func TestParseAuthEventWrapperStillWorks(t *testing.T) {
	x := `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System><EventID>4625</EventID><EventRecordID>42</EventRecordID>
  <TimeCreated SystemTime='2026-10-08T09:00:00.000000000Z'/></System>
  <EventData><Data Name='TargetUserName'>administrator</Data></EventData></Event>`
	evt, err := parseAuthEvent(x)
	if err != nil || evt.Action != "failed" {
		t.Errorf("parseAuthEvent = (%+v, %v)", evt, err)
	}
}

// ポーリング経路が重複排除を通っていること。
//
// **run / pollOnce は `//go:build windows` の中なので、Linux CI では一度も
// コンパイルされない。** 呼び出しが外れても、上の検査はすべて緑のまま通る
// ——authSeen 単体は正しく動くからである。外れたことに気づけるのはここだけ。
// etw_reporting_contract_test.go と同じ理由で、ソースを文字として読む。
//
// 経路は run → pollOnce の 2 段である（配送 0 件の定期報告を入れたときに
// 分けた）。**run の本体だけを読むと、pollOnce 側の呼び出しが外れても緑に
// なる。** 連鎖そのものも検査する: run が pollOnce を呼び、その先で
// shouldDeliver と prune が呼ばれていること。
func TestPollingLoopGoesThroughTheDedup(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "auth_collector.go", nil, parser.ParseComments)
	if err != nil {
		t.Fatalf("auth_collector.go を読めません: %v", err)
	}

	bodies := map[string]*ast.BlockStmt{}
	for _, d := range f.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv != nil {
			bodies[fn.Name.Name] = fn.Body
		}
	}
	if bodies["run"] == nil {
		t.Fatal("run メソッドが見つかりません")
	}

	// run から辿れるメソッド（同じレシーバ上のもの）を 1 段ずつ広げる。
	reached := map[string]bool{"run": true}
	calls := func(body *ast.BlockStmt) []string {
		var names []string
		ast.Inspect(body, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok {
				names = append(names, sel.Sel.Name)
			}
			return true
		})
		return names
	}
	for grew := true; grew; {
		grew = false
		for name := range reached {
			body := bodies[name]
			if body == nil {
				continue
			}
			for _, callee := range calls(body) {
				if bodies[callee] != nil && !reached[callee] {
					reached[callee] = true
					grew = true
				}
			}
		}
	}

	if !reached["pollOnce"] {
		t.Error("run が pollOnce を呼んでいません。ポーリング経路が辿れていません")
	}

	var sawShouldDeliver, sawPrune bool
	for name := range reached {
		for _, callee := range calls(bodies[name]) {
			switch callee {
			case "shouldDeliver":
				sawShouldDeliver = true
			case "prune":
				sawPrune = true
			}
		}
	}

	if !sawShouldDeliver {
		t.Error("ポーリング経路が shouldDeliver を通っていません。" +
			"同じイベントを 10 秒ごとに永久に再送します（実測 23,498 回）")
	}
	if !sawPrune {
		t.Error("ポーリング経路が prune を呼んでいません。送信済みの記録が際限なく溜まります")
	}
}

// 重複で捨てた分が内訳に出ること。
//
// 重複排除と定期報告を合わせると、**設計どおり捨てる 3 つ目の種類**ができる。
// 数えないと、窓が同じイベントを掴み直しただけの端末で「取得 N / 配送 0」と
// なり、N がどの欄にも現れない——取りこぼしを疑わせる。意図的な除外を
// 「パース失敗」に混ぜていたのと同じ誤りを、別の欄で作り直すことになる。
func TestDuplicatesAreCountedNotLostFromTheReport(t *testing.T) {
	// 10 件取得し、7 件は既送の重複、2 件は対象外、1 件だけ配送。
	// 取りこぼしが 1 件あるので報告が出る。
	iv := authDrainCounts{received: 11, delivered: 1, duplicate: 7, filtered: 2, parseFail: 1}
	rep := buildAuthReport(authReportPolling, iv, iv, reportInterval, pastNoEventGrace)
	if !rep.Warn {
		t.Fatal("パース失敗があるのに報告されていません")
	}
	if got := attrValue(t, rep.Attrs, "既に送った重複"); got != uint64(7) {
		t.Errorf("既に送った重複 = %v, want 7", got)
	}

	// 内訳が取得を説明し切っていること。これが崩れると読んだ側が差分を
	// 取りこぼしと読む。
	sum := iv.delivered + iv.duplicate + iv.filtered + iv.renderFail + iv.parseFail
	if sum != iv.received {
		t.Errorf("内訳の合計 %d が取得 %d を説明していません", sum, iv.received)
	}
}

// 全件が重複だったポーリングは黙る。無人の端末では窓が同じイベントを毎回
// 掴み直すので、ここで鳴らすと既定経路の全機で 5 分ごとに永久に出る。
func TestPollingAllDuplicatesIsQuiet(t *testing.T) {
	c := authDrainCounts{received: 7, duplicate: 7}
	if rep := buildAuthReport(authReportPolling, c, c, reportInterval, pastNoEventGrace); rep.Warn {
		t.Errorf("無人機で 5 分ごとに出る情報行です: %q %v", rep.Msg, rep.Attrs)
	}
}
