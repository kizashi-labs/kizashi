package agentdist

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// 配れない状態を 1 つずつ作ります。**switch の順番があるので、上位の条件を
// 満たしたうえで下位を壊します** —— そうしないと、どの case でも同じ
// （いちばん上の）原因が返り、検査が全部通ってしまいます。
func stateFor(cause string) ManifestState {
	ok := ManifestState{
		ManifestPresent: true, SignaturePresent: true, SignatureValid: true,
		Advertised: "1.0.0", ManifestVersion: "1.0.0",
	}
	switch cause {
	case FaultReadError:
		ok.ReadError = "permission denied"
	case FaultManifestMissing:
		ok.ManifestPresent = false
	case FaultSignatureMissing:
		ok.SignaturePresent = false
	case FaultSignatureInvalid:
		ok.SignatureValid = false
	case FaultAdvertisedEmpty:
		ok.Advertised = ""
	case FaultVersionMismatch:
		ok.ManifestVersion = "0.9.0"
	case FaultArtifactsMissing:
		ok.Missing = []string{"edr-agent-linux-amd64"}
	case FaultArtifactsMismatched:
		ok.Mismatched = []string{"edr-agent-linux-amd64"}
	}
	return ok
}

// TestEveryCauseIsReachableAndNamed は、宣言した原因が全部**実際に返る**こと。
//
// 一覧に語を並べるだけなら、到達しない語を混ぜても気づけません。到達しない語は
// 指標に 0 として出続けるので、**「その原因は起きていない」と読めてしまいます。**
func TestEveryCauseIsReachableAndNamed(t *testing.T) {
	for _, c := range AllFaultCauses {
		st := stateFor(c)
		if got := st.Cause(); got != c {
			t.Errorf("%s を意図した状態から Cause() = %q。"+
				"switch の順番か、状態の作り方が合っていません", c, got)
		}
		if st.Deliverable() {
			t.Errorf("%s の状態が Deliverable() = true。原因を作れていません", c)
		}
		if st.Reason() == "" {
			t.Errorf("%s に理由の文がありません", c)
		}
	}
}

// TestCauseAndDeliverableAgree は **「原因がある ⟺ 配れない」** を留めます。
//
// この 2 つは別々に計算されるので、片方だけが条件を見落とすとずれます。
// ずれると**指標が矛盾します** —— `edr_agent_manifest_fault{cause=…} = 1` と
// `edr_agent_manifest_deliverable = 1` が同時に立ち、アラートは鳴らないのに
// 原因だけが出る（またはその逆）。読んだ人はどちらを信じるか決められません。
//
// 実際に見つけました（2026-09-24）。`Deliverable()` が `ReadError` を見て
// おらず、「読めなかったが他は揃っている」で矛盾しました。**いまの
// CheckManifest では起きない状態**ですが、起きないことに依存した一致は
// 依存が消えた瞬間に壊れます。
func TestCauseAndDeliverableAgree(t *testing.T) {
	states := []ManifestState{stateFor("")}
	for _, c := range AllFaultCauses {
		states = append(states, stateFor(c))
	}
	// 複数の原因が同時にある状態も見る（switch は 1 つしか返さないが、
	// 「配れない」はどちらでも成り立つ必要がある）。
	multi := stateFor(FaultSignatureInvalid)
	multi.Missing = []string{"x"}
	multi.Mismatched = []string{"y"}
	states = append(states, multi)

	for _, st := range states {
		hasCause := st.Cause() != FaultNone
		if hasCause == st.Deliverable() {
			t.Errorf("原因=%q と Deliverable()=%v が食い違っています: %+v",
				st.Cause(), st.Deliverable(), st)
		}
	}
}

// TestDeliverableHasNoCause は、配れるときに原因が残らないこと。
func TestDeliverableHasNoCause(t *testing.T) {
	ok := stateFor("")
	if !ok.Deliverable() {
		t.Fatal("配れる状態を作れていません")
	}
	if c := ok.Cause(); c != FaultNone {
		t.Errorf("配れるのに Cause() = %q", c)
	}
	if r := ok.Reason(); r != "" {
		t.Errorf("配れるのに Reason() = %q", r)
	}
}

// TestEveryFaultBranchHasACause は**新しい失敗の型を足したとき**に落ちます。
//
// `fault()` の switch に case を 1 つ足して `AllFaultCauses` に語を足さないと、
// その原因は指標に一度も現れません。**アラートは鳴るのに原因が空欄**になり、
// 2026-09-23 に起きたのと同じ形（「食い違う配布物が 0 件あります」）に戻ります。
//
// 上の表と件数が合っているかを AST で見ます。**表だけを数えても、表に書き忘れた
// case は見えません** —— 数える対象は実装側の switch です。
func TestEveryFaultBranchHasACause(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "manifest_check.go", nil, 0)
	if err != nil {
		t.Fatalf("manifest_check.go を読めません: %v", err)
	}

	var cases int
	var found bool
	ast.Inspect(f, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "fault" || fn.Recv == nil {
			return true
		}
		found = true
		ast.Inspect(fn.Body, func(m ast.Node) bool {
			sw, ok := m.(*ast.SwitchStmt)
			if !ok {
				return true
			}
			for _, stmt := range sw.Body.List {
				cc, ok := stmt.(*ast.CaseClause)
				if !ok || cc.List == nil { // default は原因なし
					continue
				}
				cases++
			}
			return true
		})
		return false
	})

	if !found {
		t.Fatal("fault() が見つかりません。改名したなら、この検査も追うこと")
	}
	if cases != len(AllFaultCauses) {
		t.Errorf("fault() の case が %d 件、AllFaultCauses が %d 件です。"+
			"失敗の型を足したら原因の語も足してください —— "+
			"**足さないと、その原因は指標に一度も現れません**（アラートは鳴るのに原因が空欄）",
			cases, len(AllFaultCauses))
	}
}
