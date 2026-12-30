package agentstatus_test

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

	"github.com/edr-platform/server/internal/agentstatus"
)

// **`agents.status` の除外に `'deleted'` を落とした箇所を留めます。**
//
// これは分類ではなく欠陥の記録です。実測 (2026-09-24、main の HEAD):
// migration 485 が `'deleted'` を新設したのに、`agents` を status で絞る
// 8 か所が追随しておらず、**退役させた端末にオフライン警報が 10 分ごと、
// 脆弱性・コンプライアンス警報も出続けていました。**
//
// 綴りが 4 通りに割れていたのが効いています:
//
//	NOT IN ('isolated','offline','inactive')   1 か所
//	<> 'inactive'                             4 か所
//	NOT IN ('offline','inactive')              3 か所
//
// **同じ問いに 4 つの書き方があると、次の値でまた同じことが起きます。**
// だから綴りではなく `agentstatus.GoneSQL` から取ります。
//
// 落とすと、向きによって壊れ方が変わります:
//
//	NOT IN に落とす  →  退役した端末に警報が出続ける（今回）
//	IN     に落とす  →  退役した端末が一覧や台数に残る
const goneScanRoot = ".."

// goneOmissions — 未修正の箇所。**鍵は path で、値はその file に残っている数**。
// 行番号を鍵にすると無関係な編集で落ちます。
//
// **空であることが規則です。** 落とした箇所を1つでも足すと、ここに書くまで
// 通りません —— 書けないなら、それは `agentstatus.GoneSQL` から取る合図です。
var goneOmissions = map[string]int{}

// agentsQuery — `agents` 表を問うている文か。
//
// `agent_commands` や `agent_packages` を部分一致で拾わないよう `\b` を置きます。
var agentsQuery = regexp.MustCompile(`(?i)(?:FROM|JOIN|UPDATE|INTO)\s+agents\b`)

// lifecycleExclusion — 端末の生死で絞っている並び。
//
// **`offline` / `inactive` / `isolated` を名指しする形だけを対象にします。**
// `status = $1` のようなパラメータ化された絞り込みは、何が入るか静的には
// 分からないので対象外です（走査で嘘を言うより、見ないと言う方がよい）。
var lifecycleExclusion = regexp.MustCompile(
	`status\s*(?:<>|!=)\s*'(?:offline|inactive|isolated)'` +
		`|status\s+NOT\s+IN\s*\([^)]*'(?:offline|inactive|isolated)'[^)]*\)`)

// omitsGone — その並びが `'deleted'` を落としているか。
//
// **切り出してあるのは、判定を潰す変異を殺せるようにするためです。**
func omitsGone(run string) bool {
	return !strings.Contains(run, "'"+agentstatus.Deleted+"'")
}

// pinnedToLiveStatus — その問い合わせが status を1つの生きた値に固定しているか。
//
// **肯定の絞り込みは、除外を全部含みます。** `detection/risk_action.go` が
// これでした:
//
//	AND a.status != 'isolated'
//	AND a.status = 'online'
//
// 下の行だけで `'deleted'` も `'inactive'` も入りません。上の行は念のための
// 重複で、そこに `'deleted'` を足すのは雑音です。**走査は最初この 1 件を
// 違反として挙げました** —— 除外の並びだけを見て、隣の肯定を見ていなかった。
//
// これを見ないと、直す必要のない箇所を直させることになり、走査が信用を失います。
var pinnedToLiveStatus = regexp.MustCompile(`status\s*=\s*'(?:online|offline|inactive|isolated|pending)'`)

// joinConcat — 文字列の連結鎖を1つのテキストに畳む。
//
// **これが無いと、直した側が違反に見えます。** 修正後の SQL は
//
//	`... NOT IN ('isolated', 'offline', 'inactive', ` + agentstatus.GoneSQL + `)`
//
// と**リテラルが割れていて**、片方だけを見ると `'deleted'` が無いように見え、
// もう片方だけを見ると `agents` を問うているように見えません。定数の側は
// 値に置き換えて畳みます。
func joinConcat(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.BinaryExpr:
		if v.Op != token.ADD {
			return ""
		}
		return joinConcat(v.X) + joinConcat(v.Y)
	case *ast.BasicLit:
		if v.Kind != token.STRING {
			return ""
		}
		s := v.Value
		if len(s) >= 2 {
			s = s[1 : len(s)-1] // 引用符を外す（生文字列もこれで足りる）
		}
		return s
	case *ast.SelectorExpr:
		// agentstatus.GoneSQL / alertstatus.ClosedSQL などの定数。
		// **値を知っているものだけ置き換えます。** 知らない定数を空にすると、
		// そこに `'deleted'` があったかどうかを言えなくなるので、印を残します。
		if id, ok := v.X.(*ast.Ident); ok {
			switch id.Name + "." + v.Sel.Name {
			case "agentstatus.GoneSQL":
				return agentstatus.GoneSQL
			case "agentstatus.NotGoneSQL":
				return agentstatus.NotGoneSQL
			case "agentstatus.Deleted":
				return agentstatus.Deleted
			}
		}
		return "\x00" // 未知の定数。並びの途中にあれば判定を保留する印
	default:
		// ★**変数も「知らないもの」である。** `"SELECT COUNT(*) FROM agents "+where`
		// のように where を変数で渡す書き方があり、空文字を返すと
		// **「除外が無い SQL」に見えます**（実測: `store/agents.go` の一覧の
		// 総数がそれで、除外は agentListWhere が組み立てていた）。
		// 知らないものは知らないと言う。
		return "\x00"
	}
}

func TestNoAgentsQueryOmitsGone(t *testing.T) {
	found := map[string]int{}

	err := filepath.WalkDir(goneScanRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "testdata" || d.Name() == "vendor" {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path) // #nosec G304 -- 走査対象は repo 内の固定パス
		if err != nil {
			return err
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, src, 0)
		if err != nil {
			// ★**握りつぶさない。** 読めなかった file は走査から消え、中に
			// 何が書いてあっても 0 件になる —— 走査が「見つからない」と
			// 言ったのか「見なかった」のかが区別できない。
			// `internal/tick` の `TestNoScanSwallowsAParseFailure` が
			// これを留めていて、**この検査を入れた PR で自分が引っかかった。**
			// （変更したパッケージだけを回していて、`./internal/tick/` を
			// 回していなかったので気づくのが遅れた。）
			return fmt.Errorf("%s を parse できません: %w", path, err)
		}

		ast.Inspect(f, func(n ast.Node) bool {
			var text string
			switch v := n.(type) {
			case *ast.BinaryExpr:
				text = joinConcat(v)
			case *ast.BasicLit:
				text = joinConcat(v)
			default:
				return true
			}
			if text == "" || strings.Contains(text, "\x00") {
				return true
			}
			if !agentsQuery.MatchString(text) {
				return true
			}
			if pinnedToLiveStatus.MatchString(text) {
				return true
			}
			for _, run := range lifecycleExclusion.FindAllString(text, -1) {
				if omitsGone(run) {
					rel, _ := filepath.Rel(goneScanRoot, path)
					found[filepath.ToSlash(rel)]++
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("走査に失敗しました: %v", err)
	}

	// **走査が空振りしていないことを確かめます。** 正規表現や畳み込みが壊れると
	// 違反 0 件になり、「直った」と見分けが付きません。`agents` を status で
	// 絞っている箇所は実測 8 か所あるので、1 つも見つからなければ走査の故障です。
	sites := countLifecycleSites(t)
	if sites < 5 {
		t.Fatalf("端末の生死で絞っている箇所が %d 件しか見つかりません —— "+
			"走査が壊れています（実測では 8 か所）", sites)
	}

	for path, n := range found {
		if allowed, ok := goneOmissions[path]; ok && allowed >= n {
			continue
		}
		t.Errorf("%s: `agents` を status で絞っているのに '%s' を落としています (%d 箇所)。"+
			"agentstatus.GoneSQL から取ってください —— 退役した端末に警報が出続けます",
			path, agentstatus.Deleted, n)
	}

	// 台帳に残っているのに直っている行は消してもらう。
	var stale []string
	for path := range goneOmissions {
		if found[path] == 0 {
			stale = append(stale, path)
		}
	}
	sort.Strings(stale)
	for _, path := range stale {
		t.Errorf("%s は goneOmissions に載っていますが、もう落としていません。"+
			"台帳から消してください", path)
	}
}

// countLifecycleSites — 端末の生死で絞っている箇所の総数（落としているかは問わない）。
func countLifecycleSites(t *testing.T) int {
	t.Helper()
	n := 0
	err := filepath.WalkDir(goneScanRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") ||
			strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path) // #nosec G304 -- 走査対象は repo 内の固定パス
		if err != nil {
			return err
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, src, 0)
		if err != nil {
			// 上と同じ理由で握りつぶさない。**数が少なく出る方向に壊れるので、
			// この数を「走査が空振りしていない証拠」に使えなくなる。**
			return fmt.Errorf("%s を parse できません: %w", path, err)
		}
		ast.Inspect(f, func(node ast.Node) bool {
			var text string
			switch v := node.(type) {
			case *ast.BinaryExpr:
				text = joinConcat(v)
			case *ast.BasicLit:
				text = joinConcat(v)
			default:
				return true
			}
			if text == "" || !agentsQuery.MatchString(text) ||
				pinnedToLiveStatus.MatchString(text) {
				return true
			}
			n += len(lifecycleExclusion.FindAllString(text, -1))
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("走査に失敗しました: %v", err)
	}
	return n
}

// TestGoneSQLMatchesGone — 一覧と SQL 形が食い違わないこと。
func TestGoneSQLMatchesGone(t *testing.T) {
	var want []string
	for _, s := range agentstatus.Gone {
		want = append(want, "'"+s+"'")
	}
	if got := strings.Join(want, ","); got != agentstatus.GoneSQL {
		t.Errorf("GoneSQL %q が Gone %v と食い違っています（%q のはず）",
			agentstatus.GoneSQL, agentstatus.Gone, got)
	}
}
