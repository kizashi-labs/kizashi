package alertstatus_test

import (
	"strings"
	"testing"
)

// **`ActiveSQL` と `Active` が食い違うと、Go の判定と SQL の判定が別のことを
// 言い始めます。** `Closed` 側と同じ理由で留めます。
func TestActiveSQLMatchesActive(t *testing.T) {
	if want := sqlOf(ActiveForTest()); ActiveSQLForTest() != want {
		t.Errorf("`ActiveSQL` が %q で、`Active` から作った %q と違います。"+
			"**周期実行の書き手が「まだ開いているか」を別の集合で測り始めます**",
			ActiveSQLForTest(), want)
	}
}

// **`Active` と `Closed` が重なると、同じ status が両方に入ります。**
// 重なった status は「開いているので作り直さない」と「終わっているので
// 保持期間で消す」の両方に当たり、どちらが先に走るかで結果が変わります。
func TestActiveDoesNotOverlapClosed(t *testing.T) {
	closed := map[string]bool{}
	for _, s := range ClosedForTest() {
		closed[s] = true
	}
	for _, s := range ActiveForTest() {
		if closed[s] {
			t.Errorf("status %q が `Active` と `Closed` の両方にあります。"+
				"**「まだ開いている」と「もう終わっている」が同時に真になります**", s)
		}
	}
}

// **`IsActive` と `IsClosed` が同じ status に両方 true を返さないこと。**
// 関数の側でも重なりを留めます（集合を直して関数を直し忘れる形を防ぐ）。
func TestIsActiveAndIsClosedAgree(t *testing.T) {
	for _, s := range append(append([]string{}, ActiveForTest()...), ClosedForTest()...) {
		if IsActiveForTest(s) && IsClosedForTest(s) {
			t.Errorf("status %q に `IsActive` と `IsClosed` が両方 true を返します", s)
		}
	}
	// 知らない status はどちらでもない。**「開いている」に寄せないこと** ——
	// 寄せると、未知の status の警報が永久に作り直されなくなります。
	if IsActiveForTest("まだ無い状態") {
		t.Error("知らない status に `IsActive` が true を返します。" +
			"**その status の警報は二度と作り直されません**")
	}
}

// `AwaitingHuman` は「人の判定（解決・誤検知）が付いていないもの」の全部であること。
// 状態を足したときにどちらにも入れ忘れると、相関がその状態のアラートだけの
// 活動を黙って見送る。
func TestAwaitingHumanIsWhatPeopleHaveNotJudged(t *testing.T) {
	if want := sqlOf(AwaitingHumanForTest()); AwaitingHumanSQLForTest() != want {
		t.Errorf("`AwaitingHumanSQL` が %q で、`AwaitingHuman` から作った %q と違います",
			AwaitingHumanSQLForTest(), want)
	}
	judged := map[string]bool{strings.Trim(FalsePositiveSQLForTest(), "'"): true}
	for _, s := range HumanResolvedForTest() {
		judged[s] = true
	}
	awaiting := map[string]bool{}
	for _, s := range AwaitingHumanForTest() {
		awaiting[s] = true
	}
	for _, s := range append(append([]string{}, ActiveForTest()...), ClosedForTest()...) {
		if judged[s] == awaiting[s] {
			t.Errorf("status %q: 人の判定あり=%v・人の判定待ち=%v。どちらか一方だけに入れること",
				s, judged[s], awaiting[s])
		}
	}
}

// ★**`contained` を入れないこと。** `alerts.status` には出てこない語彙で、
// インシデント側（`IncidentClosed` の注記）のものです。入れると、`alerts` を
// 読む側が存在しない状態を待ち続けます。
func TestActiveIsAlertVocabularyNotIncident(t *testing.T) {
	for _, s := range ActiveForTest() {
		if s == "contained" {
			t.Error("`Active` に `contained` が入っています。" +
				"**これはインシデントの語彙で、`alerts.status` には出てきません**")
		}
	}
	if !strings.Contains(ActiveSQLForTest(), "'open'") {
		t.Error("`ActiveSQL` に 'open' が入っていません")
	}
}
