package remediation

import (
	"context"
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// 自動対応ルールが、プロセス内のスライスだけに戻っていないこと。
//
// ── 何が起きていたか ────────────────────────────────────────────────
//
// AddRule / EnableRule は e.rules スライスしか触らなかった。
//
//	**運用者が画面から登録した自動対応ルールは、再起動やデプロイで消える。**
//
// 消えた後は組み込み 4 本だけで動き続ける。**一覧には 4 本並ぶので空では
// なく、消えたことが異常に見えない。** 検知が鳴っても、自分で足した隔離や
// プロセス停止は走らない。画面にもログにも出ない。
//
// remediation_rules 表 (migration 176) は最初からあり、列は構造体とほぼ
// 1 対 1 だった。RollbackTimeout だけ列が無かったので migration 486 で足した。
//
// ── 組み込みは表に入れない ──────────────────────────────────────────
//
// 組み込みルールはコードが正。表に入れると、版を上げて内容を直しても既存
// 環境に反映されない（この repo には `rules` 表の正が `rulepacks` なのに
// migration で直そうとして 4 回失敗した前例がある）。
//
// そのぶん組み込みの切り替えは保存できない。**黙って成功にせず**
// ErrBuiltinNotPersisted を返す。

func engineSource(t *testing.T) string {
	t.Helper()
	// 注記を落として返す（srcscan）。注記に同じ文字列があっても満たされないように（台帳 P4-22）。
	code, err := srcscan.ReadCode("engine.go")
	if err != nil {
		// **skip にしない。** 読めないなら確かめていない。
		t.Fatalf("engine.go を読めません: %v", err)
	}
	return code
}

func methodBody(t *testing.T, src, name string) string {
	t.Helper()
	var code strings.Builder
	for _, line := range strings.Split(src, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "//") {
			continue
		}
		code.WriteString(line)
		code.WriteString("\n")
	}
	c := code.String()
	head := "func (e *Engine) " + name + "("
	i := strings.Index(c, head)
	if i < 0 {
		t.Fatalf("Engine.%s が見つかりません", name)
	}
	rest := c[i:]
	if j := strings.Index(rest[1:], "\nfunc "); j >= 0 {
		rest = rest[:j]
	}
	return rest
}

// ルールの追加・切り替え・読み込みが表に届くこと。
func TestRuleChangesReachTheTable(t *testing.T) {
	src := engineSource(t)

	for _, c := range []struct {
		fn   string
		want *regexp.Regexp
		what string
	}{
		{"AddRule", regexp.MustCompile(`INSERT INTO remediation_rules[\s\S]*UPDATE remediation_rules`), "INSERT と UPDATE の両方"},
		{"EnableRule", regexp.MustCompile(`UPDATE remediation_rules`), "UPDATE"},
		{"LoadRulesFromDB", regexp.MustCompile(`FROM remediation_rules`), "SELECT"},
	} {
		body := methodBody(t, src, c.fn)
		if !c.want.MatchString(body) {
			t.Errorf("Engine.%s に %s がありません。**スライスだけを触る形に戻すと、"+
				"運用者が足したルールが再起動で消えます**", c.fn, c.what)
		}
	}

	// RollbackTimeout を保存しないと、復元したルールが「解除されない隔離」になる。
	add := methodBody(t, src, "AddRule")
	if !strings.Contains(add, "rollback_timeout_seconds") {
		t.Error("AddRule が rollback_timeout_seconds を保存していません。" +
			"**隔離の自動解除までの猶予が消えると、解除されない隔離になります**")
	}
	load := methodBody(t, src, "LoadRulesFromDB")
	if !strings.Contains(load, "rollback_timeout_seconds") {
		t.Error("LoadRulesFromDB が rollback_timeout_seconds を読んでいません")
	}
}

// 失敗が呼び出し側に届く形であること。
func TestRuleChangesReportFailure(t *testing.T) {
	src := engineSource(t)
	for _, want := range []*regexp.Regexp{
		regexp.MustCompile(`func \(e \*Engine\) AddRule\(ctx context\.Context, rule \*RemediationRule\) \(\*RemediationRule, error\)`),
		regexp.MustCompile(`func \(e \*Engine\) EnableRule\(ctx context\.Context, id string, enabled bool\) \(bool, error\)`),
		regexp.MustCompile(`func \(e \*Engine\) LoadRulesFromDB\(ctx context\.Context\) \(int, error\)`),
	} {
		if !want.MatchString(src) {
			t.Errorf("署名が違います（error を返していません）: %s", want)
		}
	}
}

// 1 件でも読めなければ全体を失敗にすること。
//
// **continue で飛ばすと、自動対応ルールが 1 本だけ黙って消える。**
// 残りは読めているので件数はそれらしく見える。除外リストと同じ判断。
func TestLoadRulesDoesNotSkipRows(t *testing.T) {
	body := methodBody(t, engineSource(t), "LoadRulesFromDB")
	// **`continue` を一律に禁じない。** このメソッドには組み込みとの
	// 重ね処理にも continue があり、そちらは行を落としていない。
	// 見るのは `rows.Next()` のループ本体だけ。
	//
	// （最初 body 全体を見て落ちた ——「ゲートが広すぎる」と
	// 「実装が間違っている」は外形が同じなので、必ず中身を見る。）
	i := strings.Index(body, "for rows.Next()")
	if i < 0 {
		t.Fatal("LoadRulesFromDB に rows.Next() のループがありません")
	}
	loop := body[i:]
	if j := strings.Index(loop, "rows.Err()"); j >= 0 {
		loop = loop[:j]
	}
	if strings.Contains(loop, "continue") {
		t.Error("LoadRulesFromDB が読めない行を continue で飛ばしています。" +
			"**ルールが 1 本消えると、その自動対応だけが走らなくなります**")
	}
	if !strings.Contains(body, "rows.Err()") {
		t.Error("LoadRulesFromDB が rows.Err() を見ていません")
	}
}

// 表への書き込みが失敗したらメモリも変えないこと。
//
// **片方だけ入ると、動いている間は効くのに再起動で消える。**
// 自動対応は隔離を含むので、「効いていたはずの期間」が後から分からなくなる。
func TestMemoryIsNotUpdatedBeforeTheTable(t *testing.T) {
	body := methodBody(t, engineSource(t), "AddRule")
	lock := strings.Index(body, "e.mu.Lock()")
	if lock < 0 {
		t.Fatal("AddRule に e.mu.Lock() がありません")
	}
	if !strings.Contains(body[:lock], "INSERT INTO remediation_rules") {
		t.Error("AddRule が、表へ書く前にメモリを更新しています。" +
			"**表への書き込みが失敗したらメモリも変えないこと**")
	}
}

// 組み込みルールの切り替えが、保存されないことを隠さないこと。
func TestBuiltinToggleIsNotSilent(t *testing.T) {
	e := NewEngine(nil, nil)
	LoadBuiltins(e)

	ids := builtinIDs()
	if len(ids) == 0 {
		t.Fatal("組み込みルールが 1 本もありません")
	}
	var id string
	for k := range ids {
		id = k
		break
	}

	found, err := e.EnableRule(context.Background(), id, false)
	if !found {
		t.Error("組み込みルールが見つかりませんでした")
	}
	if !errors.Is(err, ErrBuiltinNotPersisted) {
		t.Errorf("組み込みルールの切り替えが ErrBuiltinNotPersisted を返しません（%v）。"+
			"**自動対応を止めるつもりで無効化した人に、再起動で戻ることが届きません**", err)
	}
	// メモリ上は効いていること。届けるのは「保存されない」であって
	// 「切り替わらない」ではない。
	for _, r := range e.GetRules() {
		if r.ID == id && r.Enabled {
			t.Error("組み込みルールの切り替えがメモリ上でも効いていません")
		}
	}
}

// 組み込みが表に入らないこと。
//
// **入れると、版を上げてコードを直しても既存環境に反映されない。**
func TestBuiltinsAreNotWrittenToTheTable(t *testing.T) {
	b, err := os.ReadFile("builtins.go")
	if err != nil {
		t.Fatalf("builtins.go を読めません: %v", err)
	}
	src := srcscan.Code(b)
	if !strings.Contains(src, "e.addInMemory(rule)") {
		t.Error("LoadBuiltins が addInMemory を使っていません。" +
			"**組み込みはコードが正なので、表に入れないこと**")
	}
	if strings.Contains(src, "INSERT INTO remediation_rules") {
		t.Error("builtins.go が表へ書いています。組み込みは表に入れないこと")
	}
}

// 読み込みが組み込みを消さないこと。
func TestLoadDoesNotDropBuiltins(t *testing.T) {
	body := methodBody(t, engineSource(t), "LoadRulesFromDB")
	if regexp.MustCompile(`e\.rules\s*=\s*loaded`).MatchString(body) {
		t.Error("LoadRulesFromDB が e.rules を置き換えています。" +
			"**LoadBuiltins が入れた組み込み 4 本が消えます**")
	}
}
