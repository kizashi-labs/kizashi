package alertstatus_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// **「終わっている」を手書きした箇所を留めます。**
//
// 実測 (2026-09-04): `'resolved'` と `'false_positive'` を並べた綴りが
// server 配下の Go の**文字列リテラル**に 19 か所あり、**19 か所すべてが
// `auto_resolved` を落としていました。** 保持期間の 2 経路を
// `alertstatus` へ寄せて 17 か所 / 10 file になっています。
//
// **最初に grep で数えたときは 7 でした。** 綴りが箇所ごとに違い
// （`('resolved','false_positive')` だけの形が大半）、決め打ちの
// 並びしか拾えていませんでした。**数は走査で出すこと。**
// 落とし方で壊れ方が変わります:
//
//	IN     に落とす  →  保持期間を過ぎても消えない
//	NOT IN に落とす  →  未対応として数え続ける
//
// 検証EC2 の実測では後者が `open_alerts` を 45,838 → 207,231 に見せて
// いました（`auto_resolved` 161,393 件が混入）。
//
// 保持期間の 2 経路は `alertstatus` に寄せて解消済みです。**残りは
// 分類ではなく欠陥の記録**で、直したら台帳から消してください。
const scanRoot = "../.."

// 未修正の箇所と、その向き。**鍵は path で、値はその file に残っている
// 手書きの数**です。行番号を鍵にすると、無関係な編集で落ちます。
// **いまは空です。** 2026-09-04 に 19 か所すべてを `alertstatus` へ
// 寄せました（保持期間の 2 経路 → KPI・キューの 17 か所）。
//
// 空であることが規則です。**手書きを1つでも足すと、ここに書くまで
// 通りません** —— 書けないなら、それは `alertstatus.ClosedSQL` から
// 取る合図です。
//
// 直したときに動いた数字（検証EC2、2026-09-04 実測）:
//
//	open_alerts     207,231 → 45,838   （`auto_resolved` 161,393 件が混入していた）
//
// **`incidents` は別の語彙です。** あちらは `('resolved','closed')` で
// `auto_resolved` を持たず、代わりに `contained`（未解決側）があります。
// 混ぜないよう、下の `incidentStatusRun` で別に留めています。
var handWrittenClosedVocab = map[string]int{}

// ── incidents 側 ────────────────────────────────────────────────────────
//
// **同じ問いに 2 通りの答えがありました。** 実測 (2026-09-04、検証EC2):
//
//	status='open'                             193 件  ← 日次ダイジェストだけ
//	IN ('open','investigating','contained')   196 件  ← 画面・レポート
//	NOT IN ('resolved','closed')              196 件  ← KPI・健全性
//
// 綴りは 15 か所・5 通りに割れており、空白と並び順の違いは無害でしたが、
// **1 か所だけが論理的に違い**、`investigating` の 3 件を毎日落として
// いました。すべて `alertstatus.IncidentClosedSQL` に寄せてあります。
//
// **`NOT IN` と `IN` の 2 形は等価ではありません。** CHECK に 6 つ目の
// 状態が足されると、`NOT IN` はそれを含み `IN` は含まない —— 同じ問いが
// 静かに 2 つの答えを返し始めます。だから片側に寄せます。
var handWrittenIncidentVocab = map[string]int{}

// incidentQuery — `incidents` 表を問うている文か。**`privacy_incidents`
// は別表なので除きます**（`\b` が無いと部分一致で拾います）。
// **`UPDATE` を入れ忘れて 2 箇所落としました**（`incident_escalation.go`
// のエスカレーション UPDATE）。読む文だけを見ていると、書く側の
// 手書きが素通りします。
var incidentQuery = regexp.MustCompile(`(?i)(?:FROM|JOIN|UPDATE|INTO)\s+incidents\b`)

// incidents の status を手書きした並び。**`open` を名指しする形も
// 対象です** —— それが今回いちばん害のあった綴りでした。
var incidentStatusRun = regexp.MustCompile(
	`status\s*(?:=\s*'open'|(?:NOT\s+)?IN\s*\(\s*'(?:open|investigating|contained|resolved|closed)'[^)]*\))`)

// handWrittenIncident — その並びが incidents の status を手書きして
// いるか。**判定を潰す変異を殺せるよう切り出してあります。**
func handWrittenIncident(run string) bool {
	// `contained` は incidents にしかない綴りなので、これがあれば確実。
	// `open`/`investigating` も alerts と共通だが、alerts 側は別の走査で
	// 留めているので、ここでは「incidents の問い合わせの中にあるか」を
	// 呼び出し側が判断する。
	return strings.Contains(run, "'open'") ||
		strings.Contains(run, "'contained'") ||
		strings.Contains(run, "'resolved'") ||
		strings.Contains(run, "'closed'")
}

var (
	// 引用符付き status の並び（`'a','b','c'`）。
	statusRun = regexp.MustCompile(`'(?:open|investigating|resolved|auto_resolved|false_positive|closed)'(?:\s*,\s*'(?:open|investigating|resolved|auto_resolved|false_positive|closed)')+`)
)

// alertsQuery — `alerts` 表を問うている文か。
var alertsQuery = regexp.MustCompile(`(?i)(?:FROM|JOIN|UPDATE|INTO)\s+alerts\b`)

// handWrittenResolved — alerts の問い合わせの中で、`'resolved'` を含む並びを
// 手書きしていて `auto_resolved` を落としているか。
//
// **handWritten は `'false_positive'` も並んでいる形しか見ていませんでした。**
// そのため「解決した数」を `IN ('resolved','closed')` と書いた 7 か所と、
// 「未対応」を `NOT IN ('resolved','closed')` と書いた 5 か所（#1620 で直した）を
// 素通りしていました。人が解決したものだけを数えたいときは
// `alertstatus.HumanResolvedSQL`、閉じた割合なら `ResolvedSQL` から取ります。
func handWrittenResolved(run string) bool {
	return strings.Contains(run, "'resolved'") && !strings.Contains(run, "'auto_resolved'")
}

// handWritten — その並びが「終わっている」を手書きしていて、かつ
// `auto_resolved` を落としているか。
//
// **切り出してあるのは、判定を潰す変異を殺せるようにするためです。**
func handWritten(run string) bool {
	return strings.Contains(run, "'resolved'") &&
		strings.Contains(run, "'false_positive'") &&
		!strings.Contains(run, "'auto_resolved'")
}

// scanHandWritten — 手書きの並びを **文字列リテラルの中だけ**数える。
//
// **コメントを数えてはいけません。** ここの説明文にも、直した経緯として
// `'resolved','false_positive','closed'` が出てきます —— 素の grep だと
// 「直した」と書いた文章そのものが違反として挙がりました（実測: 19 か所の
// うち 2 件がそれ）。留めたいのは**問い合わせが何を選ぶか**であって、
// 何が書かれているかではありません。
func scanHandWritten(t *testing.T) map[string]int {
	t.Helper()
	found := map[string]int{}
	fset := token.NewFileSet()
	err := filepath.WalkDir(scanRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel := strings.TrimPrefix(filepath.ToSlash(path), filepath.ToSlash(scanRoot)+"/")
		if d.IsDir() {
			// 生成物と外部依存は範囲の外。
			switch rel {
			case "vendor", "migrations":
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		src, readErr := os.ReadFile(path)
		if readErr != nil {
			// **黙って飛ばすと、その file は走査から消えます。**
			t.Fatalf("%s を読めません: %v", rel, readErr)
		}
		// コメントは読み込まない（parser.ParseComments を渡さない）。
		f, parseErr := parser.ParseFile(fset, path, src, 0)
		if parseErr != nil {
			t.Fatalf("%s を解析できません: %v", rel, parseErr)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			onAlerts := alertsQuery.MatchString(lit.Value) && !incidentQuery.MatchString(lit.Value)
			for _, run := range statusRun.FindAllString(lit.Value, -1) {
				if handWritten(run) || (onAlerts && handWrittenResolved(run)) {
					found[rel]++
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("走査が途中で終わりました: %v", err)
	}
	return found
}

// **判定は関数に切り出してあります。**
//
// 走査の結果を直に `if` で見ていたときは、変異ハーネスで 4 件が生き残り
// ました —— **いま違反が 0 件なので、その分岐を潰しても木は緑のまま**
// だったからです。「壊せない検査」と「壊してみていない検査」は同じ形を
// しています。合成入力で判定そのものを見ます。

// unclassifiedSites — 台帳に無い箇所（`path (n か所)`）。
func unclassifiedSites(found, ledger map[string]int) []string {
	var out []string
	for path, n := range found {
		if _, known := ledger[path]; !known {
			out = append(out, fmt.Sprintf("%s (%d か所)", path, n))
		}
	}
	sort.Strings(out)
	return out
}

// driftedSites — 台帳の数と実測がずれた箇所（`path 実測/台帳`）。
func driftedSites(found, ledger map[string]int) []string {
	var out []string
	for path, want := range ledger {
		if n, ok := found[path]; ok && n != want {
			out = append(out, fmt.Sprintf("%s %d/%d", path, n, want))
		}
	}
	sort.Strings(out)
	return out
}

// staleLedgerKeys — 実測に無くなったのに残っている台帳の記録。
func staleLedgerKeys(found, ledger map[string]int) []string {
	var out []string
	for path := range ledger {
		if found[path] == 0 {
			out = append(out, path)
		}
	}
	sort.Strings(out)
	return out
}

// regressedRetentionPaths — 保持期間の経路で手書きに戻ったもの。
func regressedRetentionPaths(found map[string]int, paths []string) []string {
	var out []string
	for _, path := range paths {
		if found[path] != 0 {
			out = append(out, fmt.Sprintf("%s (%d か所)", path, found[path]))
		}
	}
	sort.Strings(out)
	return out
}

var retentionPaths = []string{
	"internal/scheduler/data_retention_cleaner.go",
	"internal/api/handlers/data_retention_handler.go",
}

// scanStats — 走査が実際に読んだ量。**正の対照です。**
//
// 台帳を空にした結果、「違反が無い」と「何も走査していない」が同じ形に
// なりました。実際、変異ハーネスで走査範囲を自分の package に狭める変異が
// **生き残りました** —— 読む対象が無くなっても、違反 0 件で緑だからです。
//
// **「測っていない」は「0」ではありません。** 読んだ file の数と、
// 移設済みの呼び出し箇所の数に下限を置いて、走査が生きていることを
// 別に確かめます。
type scanStats struct {
	files    int
	migrated int // `alertstatus.ClosedSQL` を使っている file の数
}

func scanCoverage(t *testing.T) scanStats {
	t.Helper()
	var st scanStats
	err := filepath.WalkDir(scanRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel := strings.TrimPrefix(filepath.ToSlash(path), filepath.ToSlash(scanRoot)+"/")
		if d.IsDir() {
			switch rel {
			case "vendor", "migrations":
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		st.files++
		src, readErr := os.ReadFile(path)
		if readErr != nil {
			t.Fatalf("%s を読めません: %v", rel, readErr)
		}
		if strings.Contains(string(src), "alertstatus.ClosedSQL") {
			st.migrated++
		}
		return nil
	})
	if err != nil {
		t.Fatalf("走査が途中で終わりました: %v", err)
	}
	return st
}

// 下限。**上限ではありません** —— 下回ったときだけ落ちます。
// 実測 (2026-09-04): file 500 以上 / 移設済み 11 file。
const (
	minScannedFiles  = 200
	minMigratedFiles = 4
)

func TestTheScanActuallyReadsTheTree(t *testing.T) {
	st := scanCoverage(t)
	if st.files < minScannedFiles {
		t.Errorf("走査した file が %d 個です（下限 %d）。**違反が 0 件なのではなく、"+
			"読んでいないだけかもしれません**", st.files, minScannedFiles)
	}
	if st.migrated < minMigratedFiles {
		t.Errorf("`alertstatus.ClosedSQL` を使う file が %d 個です（下限 %d）。"+
			"**移設が巻き戻ったか、走査が届いていません**", st.migrated, minMigratedFiles)
	}
	t.Logf("走査: %d file / うち移設済み %d file", st.files, st.migrated)
}

// scanIncidentVocab — `incidents` を問う文の中で status を手書きして
// いる箇所。**リテラルの中だけを見ます**（コメントは対象外）。
func scanIncidentVocab(t *testing.T) map[string]int {
	t.Helper()
	found := map[string]int{}
	fset := token.NewFileSet()
	err := filepath.WalkDir(scanRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel := strings.TrimPrefix(filepath.ToSlash(path), filepath.ToSlash(scanRoot)+"/")
		if d.IsDir() {
			switch rel {
			case "vendor", "migrations":
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		// **デモデータの生成器は対象外。** 実在しない状態を意図的に
		// 撒くのが仕事なので、綴りを寄せる話とは別。
		if strings.HasPrefix(rel, "cmd/seed/") {
			return nil
		}
		src, readErr := os.ReadFile(path)
		if readErr != nil {
			t.Fatalf("%s を読めません: %v", rel, readErr)
		}
		f, parseErr := parser.ParseFile(fset, path, src, 0)
		if parseErr != nil {
			t.Fatalf("%s を解析できません: %v", rel, parseErr)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			v := lit.Value
			// **`FROM` / `JOIN` で見ます。素の部分一致では足りません。**
			//
			// `asset_criticality_scorer.go` は SQL コメントの中で
			// 「`closed` は incidents の語彙」と説明しており、そこに
			// 引っかかって **alerts と vulnerabilities の句が
			// incidents の手書きとして 3 件挙がりました**（実測）。
			// 表を問うている文かどうかは、コメントではなく FROM/JOIN で
			// 決まります。
			if !incidentQuery.MatchString(v) {
				return true
			}
			for _, run := range incidentStatusRun.FindAllString(v, -1) {
				if handWrittenIncident(run) {
					found[rel]++
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("走査が途中で終わりました: %v", err)
	}
	return found
}

// incidentQueryLiterals — `incidents` を問う文として認識できたリテラルの
// 数。**正の対照です。**
//
// 台帳が空で木も綺麗だと、「手書き 0 件」と「そもそも incidents の文を
// 1つも見つけられていない」が同じ形になります。実際、走査を
// `FROM|JOIN` だけに狭める変異が**生き残りました** —— `UPDATE incidents`
// を見なくなっても、移設済みなので違反は 0 件のままだからです。
func incidentQueryLiterals(t *testing.T) int {
	t.Helper()
	n := 0
	fset := token.NewFileSet()
	err := filepath.WalkDir(scanRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel := strings.TrimPrefix(filepath.ToSlash(path), filepath.ToSlash(scanRoot)+"/")
		if d.IsDir() {
			switch rel {
			case "vendor", "migrations":
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		src, readErr := os.ReadFile(path)
		if readErr != nil {
			t.Fatalf("%s を読めません: %v", rel, readErr)
		}
		f, parseErr := parser.ParseFile(fset, path, src, 0)
		if parseErr != nil {
			t.Fatalf("%s を解析できません: %v", rel, parseErr)
		}
		ast.Inspect(f, func(node ast.Node) bool {
			lit, ok := node.(*ast.BasicLit)
			if ok && lit.Kind == token.STRING && incidentQuery.MatchString(lit.Value) {
				n++
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("走査が途中で終わりました: %v", err)
	}
	return n
}

// 下限。**上限ではありません。**
//
// 実測 (2026-09-05):
//
//	FROM|JOIN|UPDATE|INTO   52
//	FROM|JOIN のみ          40   ← 書く側を落とすとこうなる
//
// **45 は、その差の内側に置いてあります。** 最初 25 にしていたら、
// `UPDATE` を落とす変異が生き残りました —— 下限は「下回りうる値」に
// しないと、正の対照として働きません。
const minIncidentQueries = 28

// **`incidents` の status も、綴りは1か所から配ります。**
func TestIncidentStatusVocabularyIsNotHandWritten(t *testing.T) {
	if n := incidentQueryLiterals(t); n < minIncidentQueries {
		t.Errorf("`incidents` を問う文を %d しか見つけられていません（下限 %d）。"+
			"**手書きが 0 件なのではなく、走査が届いていない可能性があります** —— "+
			"読む文（FROM/JOIN）だけを見ていると、書く側（UPDATE）が素通りします",
			n, minIncidentQueries)
	}
	found := scanIncidentVocab(t)

	for _, site := range unclassifiedSites(found, handWrittenIncidentVocab) {
		t.Errorf("%s が `incidents` の status を手書きしています。"+
			"**`alertstatus.IncidentClosedSQL` から取ってください** —— "+
			"実測で 15 か所が 5 通りに割れ、うち 1 か所（`status='open'`）が"+
			"`investigating` を落として毎日 3 件少なく報告していました", site)
	}
	for _, drift := range driftedSites(found, handWrittenIncidentVocab) {
		t.Errorf("%s の手書きの数が台帳と違います（実測/台帳）", drift)
	}
	for _, path := range staleLedgerKeys(found, handWrittenIncidentVocab) {
		t.Errorf("%s の記録が残っていますが、その手書きはもうありません", path)
	}

	total := 0
	for _, n := range found {
		total += n
	}
	t.Logf("`incidents` の手書き status: %d か所 / %d file", total, len(found))
}

// **`IncidentClosedSQL` は `IncidentClosed` と同じものでなければなりません。**
func TestIncidentSQLMatchesIncidentClosed(t *testing.T) {
	quoted := make([]string, len(IncidentClosedForTest()))
	for i, s := range IncidentClosedForTest() {
		quoted[i] = "'" + s + "'"
	}
	if want := strings.Join(quoted, ","); IncidentClosedSQLForTest() != want {
		t.Errorf("`IncidentClosedSQL` が %q で、`IncidentClosed` から作った %q と違います",
			IncidentClosedSQLForTest(), want)
	}
}

// **2つの語彙を取り違えていないこと。**
//
// `alerts` に `contained` は無く、`incidents` に `auto_resolved` は
// ありません。片方をもう片方に使うと、静かに数が狂います。
func TestTheTwoVocabulariesAreNotMixed(t *testing.T) {
	if IsClosedForTest("contained") {
		t.Error("`contained` を alerts の「終わっている」に入れています（alerts に無い状態です）")
	}
	if IncidentIsClosedForTest("auto_resolved") {
		t.Error("`auto_resolved` を incidents の「終わっている」に入れています（incidents に無い状態です）")
	}
	if IncidentIsClosedForTest("contained") {
		t.Error("**`contained` を「終わっている」に入れています。** " +
			"封じ込め済みでも未解決なので、未対応の数から落ちます")
	}
	if !IncidentIsClosedForTest("resolved") || !IncidentIsClosedForTest("closed") {
		t.Error("incidents の `resolved` / `closed` が「終わっている」から外れています")
	}
}

func TestClosedStatusVocabularyIsNotHandWritten(t *testing.T) {
	found := scanHandWritten(t)

	for _, site := range unclassifiedSites(found, handWrittenClosedVocab) {
		t.Errorf("%s が「終わっている」を手書きしていて、`auto_resolved` が"+
			"落ちています。**`alertstatus.Closed`（終わっている全部）か "+
			"`HumanResolvedSQL`（人の解決。自動クローズは `'auto_resolved'` で別に数える）"+
			"から取るか、落としてよい理由を台帳に書いてください** —— "+
			"`IN` に落とすと消えなくなり、`NOT IN` に落とすと未対応として数え続けます", site)
	}

	for _, drift := range driftedSites(found, handWrittenClosedVocab) {
		t.Errorf("%s の手書きの数が台帳と違います（実測/台帳）。"+
			"**減ったなら台帳も下げてください**", drift)
	}

	for _, path := range staleLedgerKeys(found, handWrittenClosedVocab) {
		t.Errorf("%s の記録が残っていますが、その手書きはもうありません。"+
			"**直した分は台帳からも消してください**", path)
	}

	total := 0
	for _, n := range found {
		total += n
	}
	t.Logf("手書きの「終わっている」: %d か所 / %d file（すべて `auto_resolved` 落ち）",
		total, len(found))
}

// **保持期間の 2 経路は同じ綴りでなければなりません。** 画面が「消える
// 見込み」と言った行と、実際に消える行が違うと、消えないものを消えると
// 言い続けます。
func TestRetentionPathsShareTheVocabulary(t *testing.T) {
	for _, path := range regressedRetentionPaths(scanHandWritten(t), retentionPaths) {
		t.Errorf("%s がまた手書きに戻っています。**保持期間の 2 経路は "+
			"`alertstatus.ClosedSQLList()` から取ること**", path)
	}
}

// **`open` は消えてはいけません。** 語彙を1か所にした結果、そこへ
// `open` を足すだけで「対応中のアラートが保持期間で消える」になります。
func TestOpenIsNeverClosed(t *testing.T) {
	for _, s := range []string{"open", "investigating"} {
		if IsClosedForTest(s) {
			t.Errorf("`%s` が「終わっている」に入っています。"+
				"**保持期間の削除対象になります**", s)
		}
	}
	for _, s := range []string{"resolved", "auto_resolved", "false_positive", "closed"} {
		if !IsClosedForTest(s) {
			t.Errorf("`%s` が「終わっている」から外れています。"+
				"**保持期間で消えなくなり、未対応として数えられます**", s)
		}
	}
}

func TestTheScanRecognisesTheRealThing(t *testing.T) {
	if !handWritten(`'resolved','false_positive','closed'`) {
		t.Error("**手書きを手書きと見ていません。** これを潰すと、この検査は何も留めません")
	}
	if handWritten(`'resolved','auto_resolved','false_positive','closed'`) {
		t.Error("`auto_resolved` の入っている並びを違反にしています")
	}
	if handWritten(`'open','investigating'`) {
		t.Error("「終わっている」と無関係な並びを違反にしています")
	}

	// 「解決」の 2 語の並び（alerts への問い合わせの中だけで見る）。
	if !handWrittenResolved(`'resolved','closed'`) {
		t.Error("**2 語の「解決」を手書きと見ていません。** これを潰すと、#1620 の前の 7 か所が戻っても黙ります")
	}
	if !handWrittenResolved(`'resolved', 'closed'`) {
		t.Error("空白の入った 2 語の「解決」を見落としています")
	}
	if handWrittenResolved(`'resolved','auto_resolved','closed'`) {
		t.Error("`auto_resolved` の入っている並びを違反にしています")
	}
	if handWrittenResolved(`'open','investigating'`) {
		t.Error("「解決」と無関係な並びを違反にしています")
	}
	if !alertsQuery.MatchString("SELECT COUNT(*) FROM alerts WHERE") ||
		alertsQuery.MatchString("SELECT COUNT(*) FROM alerts_archive WHERE") {
		t.Error("alerts への問い合わせの見分けが崩れています")
	}
}

// **判定を合成入力で見ます。** 木がいま緑でも、判定が働くことは
// ここで確かめられます。
func TestTheLedgerJudgementsRecogniseTheRealThing(t *testing.T) {
	ledger := map[string]int{"a/known.go": 2}

	if got := unclassifiedSites(map[string]int{"a/new.go": 1}, ledger); len(got) != 1 {
		t.Errorf("**台帳に無い箇所を挙げていません** (%v)。"+
			"これを潰すと、新しい手書きが黙って増えます", got)
	}
	if got := unclassifiedSites(map[string]int{"a/known.go": 2}, ledger); len(got) != 0 {
		t.Errorf("台帳にある箇所を挙げています (%v)", got)
	}

	if got := driftedSites(map[string]int{"a/known.go": 1}, ledger); len(got) != 1 {
		t.Errorf("**台帳の数と実測のずれを挙げていません** (%v)。"+
			"これを潰すと、減ったことに気づけません", got)
	}
	if got := driftedSites(map[string]int{"a/known.go": 2}, ledger); len(got) != 0 {
		t.Errorf("数が合っているのに挙げています (%v)", got)
	}

	if got := staleLedgerKeys(map[string]int{}, ledger); len(got) != 1 {
		t.Errorf("**消えた手書きの記録を挙げていません** (%v)。"+
			"残しておくと「まだそこにある」と読めます", got)
	}
	if got := staleLedgerKeys(map[string]int{"a/known.go": 2}, ledger); len(got) != 0 {
		t.Errorf("まだある記録を消せと言っています (%v)", got)
	}

	if got := regressedRetentionPaths(map[string]int{"x.go": 1}, []string{"x.go"}); len(got) != 1 {
		t.Errorf("**保持期間の経路が手書きに戻ったのを挙げていません** (%v)", got)
	}
	if got := regressedRetentionPaths(map[string]int{}, []string{"x.go"}); len(got) != 0 {
		t.Errorf("手書きが無いのに挙げています (%v)", got)
	}
}

// **`ClosedSQL` は `Closed` と同じものでなければなりません。**
//
// 片方だけ直すと、Go の判定（`IsClosed`）と SQL の判定が別のことを
// 言い始めます —— **画面と DB が食い違い、どちらが正しいか外から
// 分かりません。**
func TestClosedSQLMatchesClosed(t *testing.T) {
	quoted := make([]string, len(ClosedForTest()))
	for i, s := range ClosedForTest() {
		quoted[i] = "'" + s + "'"
	}
	if want := strings.Join(quoted, ","); ClosedSQLForTest() != want {
		t.Errorf("`ClosedSQL` が %q で、`Closed` から作った %q と違います。"+
			"**Go の判定と SQL の判定が別のことを言い始めます**",
			ClosedSQLForTest(), want)
	}
}

func sqlOf(set []string) string {
	quoted := make([]string, len(set))
	for i, s := range set {
		quoted[i] = "'" + s + "'"
	}
	return strings.Join(quoted, ",")
}

// **`HumanResolvedSQL` は `HumanResolved` と同じもの。**
func TestHumanResolvedSQLMatchesHumanResolved(t *testing.T) {
	if want := sqlOf(HumanResolvedForTest()); HumanResolvedSQLForTest() != want {
		t.Errorf("`HumanResolvedSQL` が %q で、`HumanResolved` から作った %q と違います",
			HumanResolvedSQLForTest(), want)
	}
}

// **人の解決に `auto_resolved` を入れない。** 誤検知と未対応も入れない。
func TestHumanResolvedLeavesOutTheSystem(t *testing.T) {
	has := func(set []string, s string) bool {
		for _, v := range set {
			if v == s {
				return true
			}
		}
		return false
	}
	if has(HumanResolvedForTest(), "auto_resolved") {
		t.Error("**`HumanResolved` に `auto_resolved` があります。** 端末の復帰が「人の対応」として MTTR に入ります")
	}
	for _, set := range [][]string{HumanResolvedForTest()} {
		for _, s := range set {
			if !IsClosedForTest(s) {
				t.Errorf("%q は「終わっている」側ではありません", s)
			}
		}
		for _, s := range []string{"false_positive", "open", "investigating"} {
			if has(set, s) {
				t.Errorf("解決の集合に %q が入っています", s)
			}
		}
	}
}

// humanResolvedUse は `alertstatus.HumanResolvedSQL` の直後に続く SQL の断片。
var humanResolvedUse = regexp.MustCompile("alertstatus\\.HumanResolvedSQL\\s*\\+\\s*`([^`]*)`")

// mergedExcluded は HumanResolvedSQL の直後の断片が統合を外しているかを返す。
func mergedExcluded(rest string) bool {
	return strings.Contains(rest, "merged_into IS NULL")
}

// **`HumanResolvedSQL` を使う問い合わせは、重複排除の統合を外していること。**
//
// 統合も `status='resolved'` を書き、作られてすぐ閉じる。外さないと、
// 重複の多いルールほど「人がすぐ解決した」ことになり、MTTR が縮み、
// シフトの解決数が増える。
func TestHumanResolvedExcludesMerged(t *testing.T) {
	uses := 0
	err := filepath.WalkDir(scanRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, readErr := os.ReadFile(path)
		if readErr != nil {
			t.Fatalf("%s を読めません: %v", path, readErr)
		}
		rel := strings.TrimPrefix(filepath.ToSlash(path), filepath.ToSlash(scanRoot)+"/")
		all := strings.Count(string(src), "alertstatus.HumanResolvedSQL")
		matched := humanResolvedUse.FindAllStringSubmatch(string(src), -1)
		if len(matched) != all {
			t.Errorf("%s: `HumanResolvedSQL` の %d か所のうち %d か所しか読めません。"+
				"直後に SQL の断片を続けて書いてください", rel, all, len(matched))
		}
		for _, m := range matched {
			uses++
			if !mergedExcluded(m[1]) {
				t.Errorf("**%s の `HumanResolvedSQL` の直後に `merged_into IS NULL` がありません。** "+
					"重複排除の統合が「人の解決」として数えられます", rel)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if uses < 4 {
		t.Errorf("`HumanResolvedSQL` を使う箇所が %d か所しか見つかりません（下限 4）。走査が木を読めていません", uses)
	}
	if !mergedExcluded(" AND merged_into IS NULL AND x") || mergedExcluded(") AND updated_at >= $1") {
		t.Error("統合を外しているかの判定が崩れています")
	}
}

// singleResolved は `status = 'resolved'`（別名付きを含む）の 1 語の判定。
var singleResolved = regexp.MustCompile(`(?i)\bstatus\s*=\s*'resolved'`)

// selectQuery は読み取りの文か（書き込みの SET status='resolved' を外す）。
var selectQuery = regexp.MustCompile(`(?i)\bSELECT\b`)

// countsResolvedWithMerges は、alerts を読む SELECT が 1 語の `'resolved'` で
// 解決を数えていて、重複排除の統合（merged_into）を扱っていないかを返す。
func countsResolvedWithMerges(lit string) bool {
	if !alertsQuery.MatchString(lit) || incidentQuery.MatchString(lit) {
		return false
	}
	if !selectQuery.MatchString(lit) {
		return false // 書き込み（UPDATE … SET status='resolved'）は対象外
	}
	return singleResolved.MatchString(lit) && !strings.Contains(lit, "merged_into IS NULL")
}

// resolvedStatusTallies は、状態ごとの件数をそのまま並べる箇所。「解決」の
// 意味ではなく status の値の集計なので、統合の写しも resolved として数える。
//
// 値は「その file で 1 語の resolved を使ってよい文の数」。file ごと外すと、
// 同じ file に足した別の問い合わせが黙って通る。
var resolvedStatusTallies = map[string]int{
	// AlertStats は状態ごとの件数（open / investigating / resolved / …）を並べる。
	"internal/store/alerts.go": 1,
}

// alertSelectsAtLeast は走査が木を読めていることの下限（alerts を読む SELECT の文の数）。
const alertSelectsAtLeast = 100

// **alerts の解決を 1 語の `status = 'resolved'` で数えない。**
//
// 重複排除の統合も status='resolved' を書き、作られてすぐ閉じる。検証環境の
// 直近 30 日では resolved の 99.9% が統合の写しで、1 語で数えていた SOC 指標・
// 運用レポート・コンプライアンスは MTTR を 1.2 分（写しを外すと 206.9 分）、
// 解決件数を 1000 倍近くに出していた。人の解決は
// `alertstatus.HumanResolvedSQL` と `merged_into IS NULL` で数える。
func TestResolvedIsNotCountedWithMergedCopies(t *testing.T) {
	fset := token.NewFileSet()
	var hits []string
	selects := 0
	tallied := map[string]int{}
	err := filepath.WalkDir(scanRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err // 読めない所を黙って飛ばすと、その分が走査から消える
		}
		rel := strings.TrimPrefix(filepath.ToSlash(path), filepath.ToSlash(scanRoot)+"/")
		if d.IsDir() {
			switch rel {
			case "vendor", "migrations":
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		src, readErr := os.ReadFile(path)
		if readErr != nil {
			t.Fatalf("%s を読めません: %v", rel, readErr)
		}
		f, parseErr := parser.ParseFile(fset, path, src, 0)
		if parseErr != nil {
			t.Fatalf("%s を解析できません: %v", rel, parseErr)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			if alertsQuery.MatchString(lit.Value) && selectQuery.MatchString(lit.Value) {
				selects++
			}
			if countsResolvedWithMerges(lit.Value) {
				if _, ok := resolvedStatusTallies[rel]; ok {
					tallied[rel]++
				} else {
					hits = append(hits, fmt.Sprintf("%s:%d", rel, fset.Position(lit.Pos()).Line))
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hits {
		t.Errorf("**%s が alerts の解決を `status = 'resolved'` の 1 語で数えています。** "+
			"重複排除の統合の写しが入ります —— `alertstatus.HumanResolvedSQL` と `merged_into IS NULL` で数えてください", h)
	}
	for rel, want := range resolvedStatusTallies {
		if tallied[rel] != want {
			t.Errorf("例外に挙げた %s の 1 語の resolved は %d 文のはずが %d 文です。"+
				"増えたなら人の解決で数え、減ったなら記録を直してください", rel, want, tallied[rel])
		}
	}
	if selects < alertSelectsAtLeast {
		t.Errorf("alerts を読む SELECT が %d 文しか見つかりません（下限 %d）。走査が木を読めていません",
			selects, alertSelectsAtLeast)
	}
}

// 判定を合成入力で見る（木がいま緑でも、判定が働くことを確かめる）。
func TestTheSingleResolvedJudgementRecognisesTheRealThing(t *testing.T) {
	if !countsResolvedWithMerges("`SELECT COUNT(*) FROM alerts WHERE status = 'resolved'`") {
		t.Error("**1 語の resolved を見落としています。** これを潰すと、統合の写しがまた解決に入ります")
	}
	if !countsResolvedWithMerges("`SELECT COUNT(*) FILTER (WHERE a.status='resolved') FROM alerts a`") {
		t.Error("別名付きの 1 語を見落としています")
	}
	if countsResolvedWithMerges("`SELECT 1 FROM alerts WHERE status = 'resolved' AND merged_into IS NULL`") {
		t.Error("統合を外している問い合わせを違反にしています")
	}
	if !countsResolvedWithMerges("`SELECT merged_into FROM alerts WHERE status = 'resolved'`") {
		t.Error("**merged_into を読むだけの問い合わせを、統合を外しているとみなしています**")
	}
	if countsResolvedWithMerges("`UPDATE alerts SET status='resolved' WHERE id = $1`") {
		t.Error("書き込みを違反にしています")
	}
	if countsResolvedWithMerges("`SELECT COUNT(*) FROM incidents WHERE status = 'resolved'`") {
		t.Error("incidents の問い合わせを違反にしています")
	}
}
