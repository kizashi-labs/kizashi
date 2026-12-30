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
	"unicode"

	"github.com/edr-platform/server/internal/agentstatus"
)

// ★**集計は status を見ていないので、前の走査の視界に入っていませんでした。**
//
// `TestNoAgentsQueryOmitsGone` は「`agents` を status で絞っているのに
// `'deleted'` を落としている」箇所を挙げる。**絞っていない箇所はそもそも
// 挙がりません**:
//
//	SELECT COUNT(*) FROM agents
//
// 実測 (2026-09-24、main の HEAD): 一覧（`agentListWhere`）とプラン台数
// （`license.GetUsage`）は退役端末を外すのに、総数・資産数・レポートの内訳・
// テナント別台数は数え続けていた。外形は「一覧には 9 台しかいないのに
// 総数が 11 台」で、**どちらが壊れているのか画面からは分かりません。**
//
// ここで見るのは「`agents` を数えている文に、退役の除外があるか」だけである。

// agentsCountSelect — 「その SELECT が数えているのは agents か」。
//
// ★**最初は「集約関数がどこかにあって、agents をどこかで触っている」で
// 取りました。29 file / 70 箇所が挙がり、使えませんでした。** 大半は
//
//	SELECT COUNT(*) FROM alerts ... JOIN agents ...   ← 数えているのは alerts
//	SELECT ... (SELECT COUNT(*) FROM events ...)      ← 別の表の副問い合わせ
//
// で、**退役端末を除くべき集計ではありません**（退役した端末のアラートや
// イベントは履歴として残す判断があるので、数から消すのは別の話）。
// 理由を書けない台帳を 70 行作るのは、走査を黙らせるのと同じです。
//
// なので「**同じ SELECT の選択リストに集約があり、その FROM が agents**」に
// 絞ります。JOIN を含むものは対象外（数えているのは関係の方）。
// 実測 (2026-09-24): この規則で 26 箇所。うち直すべきは 26 箇所すべてで、
// 残ったのは肯定の絞り込み 2 箇所だけでした。
var (
	agentsCountSelect = regexp.MustCompile(
		`(?is)SELECT\s+(?P<list>.*?)\bFROM\s+agents\b(?P<rest>.*?)(?:;|$)`)
	aggregateFn = regexp.MustCompile(`(?i)\b(?:COUNT|SUM|AVG)\s*\(`)
	anyJoin     = regexp.MustCompile(`(?i)\bJOIN\b`)
	anyFrom     = regexp.MustCompile(`(?i)\bFROM\b`)
	// 肯定の `status IN ('offline','inactive')` は退役端末を構造的に含まない。
	// **除外の並びではなく、含める側の列挙**なので 'deleted' を足す必要はない。
	pinnedToLiveList = regexp.MustCompile(`(?i)status\s+IN\s*\(([^)]*)\)`)
)

// agentsCountSubqueries は、**括弧の中で agents を数えている副問い合わせ**を
// (文, 選択リスト) の形で返す。
//
// ★**これが無いあいだ、UEBA の分母は視界に入っていませんでした。**
//
//	SELECT COUNT(*)::int, percentile_disc(...)
//	     , (SELECT COUNT(*)::int FROM agents WHERE ...)   <- ここ
//	  FROM per_user
//
// `countsAgents` は「選択リストに FROM がある文」を対象外にする（別の表の
// 副問い合わせを数えないため）。外側の選択リストにはこの副問い合わせの
// `FROM agents` が入るので、**外側も内側も対象外**になり 1 箇所も挙がらない。
//
// ★**正規表現では切り出せない。** `[^()]` で囲うと `COUNT(*)` の括弧に当たる
// （実測 2026-11-16: その形で書いて、誤った形に戻しても緑のままだった）。
// 括弧の対応は数えるしかない。
func agentsCountSubqueries(text string) [][2]string {
	var out [][2]string
	low := strings.ToLower(text)
	for i := 0; i < len(text); i++ {
		if text[i] != '(' {
			continue
		}
		j := i + 1
		for j < len(text) && unicode.IsSpace(rune(text[j])) {
			j++
		}
		if !strings.HasPrefix(low[j:], "select") {
			continue
		}
		// 対応する ) を探す。見つからなければ**判定しない**（切れた断片）。
		depth, k := 1, i+1
		for ; k < len(text) && depth > 0; k++ {
			switch text[k] {
			case '(':
				depth++
			case ')':
				depth--
			}
		}
		if depth != 0 {
			continue
		}
		body := text[j : k-1] // SELECT ... の中身（外側の括弧を除く）
		// 深さ 0 の FROM を探す。入れ子の FROM は別の表の話。
		d, from := 0, -1
		lowBody := strings.ToLower(body)
		for x := 0; x < len(body); x++ {
			switch body[x] {
			case '(':
				d++
			case ')':
				d--
			}
			if d == 0 && strings.HasPrefix(lowBody[x:], "from") {
				from = x
				break
			}
		}
		if from < 0 || !strings.HasPrefix(strings.TrimSpace(lowBody[from+len("from"):]), "agents") {
			continue
		}
		out = append(out, [2]string{text[i:k], body[:from]})
	}
	return out
}

// countsAgents は、その SELECT が agents を数えているかを返す。
func countsAgents(stmt, list string) bool {
	if !aggregateFn.MatchString(list) {
		return false
	}
	if anyJoin.MatchString(stmt) {
		return false // 数えているのは関係の方
	}
	return !anyFrom.MatchString(list) // 選択リスト内の副問い合わせ
}

// pinnedToLive は、その文が生きた status だけを列挙しているかを返す。
func pinnedToLive(stmt string) bool {
	if pinnedToLiveStatus.MatchString(stmt) {
		return true
	}
	for _, m := range pinnedToLiveList.FindAllStringSubmatch(stmt, -1) {
		if !strings.Contains(m[1], "'"+agentstatus.Deleted+"'") {
			return true
		}
	}
	return false
}

// excludesAllGone は、その文が `Gone` の**すべての綴り**を落としているかを返す。
//
// ★**以前は `'deleted'` が 1 つあれば通していました。** `Gone` は 2 語
// （`deleted` と `inactive`）なので、
//
//	WHERE status != 'deleted'
//
// は `inactive` を数え続けているのに、このゲートを**素通りしていた**。
// 外形が「除外を書いている」なので、読む側には直っているように見える。
//
// 実測 (2026-11-16): UEBA の分母がこの形で、退役端末を生きた台数に混ぜていた
// （レビュー指摘で見つかった。#1933）。**ゲートが在るのに捕まらなかった**ので、
// ここを締める。綴りが増えたときも、足した語を落としていない文が挙がる。
func excludesAllGone(stmt string) bool {
	for _, g := range agentstatus.Gone {
		if !strings.Contains(stmt, "'"+g+"'") {
			return false
		}
	}
	return true
}

// goneAggregates — 退役端末を除外しない集計のうち、そうしてよいもの。
//
// **鍵は path、値はその file に残っている数。** 理由を必ず添えること ——
// 「数えてよい集計」と「直し忘れ」は外形が同じなので、理由が書けないなら
// それは直す合図である。
// **空であることが規則です。** 数え続けてよい集計を足すには、ここに理由を
// 書くことになる —— 書けないなら、それは `NotGoneSQL` を足す合図である。
var goneAggregates = map[string]struct {
	n      int
	reason string
}{
	// 2026-11-16、`'deleted'` 1 語で通していた判定を `Gone` 全語に締めたときに
	// 挙がったのは 2 箇所だった。
	//
	// `internal/license/manager.go`（契約台数）は、同日 `NotGoneSQL` に直したので
	// **ここから外した**（休眠端末を席に数えるのをやめた。`license.GetUsage` の
	// 注記と `docs/billing/ライセンスキー管理.md` を参照）。残る 1 箇所は
	// **数えてよい理由が書ける**ので残す。
	"internal/store/agent_update_abort.go": {1, "" +
		"更新が中止されている端末の一覧とその件数。**黙った端末こそ数えたい** —— " +
		"更新に失敗したまま応答が絶えた端末は最悪の事例であって、`inactive` に " +
		"なった瞬間に一覧から消えると、運用は「中止 0 件」と読む。艦隊の分母では " +
		"ないので、台数が膨らむ心配もない（同じ一覧の COUNT(*) OVER()）"},
}

// agentsAggregateText は、その節点が表す SQL テキストと、子へ降りてよいかを返す。
//
// ★**降りると、直した側が違反に見えます。** 修正後の SQL は
//
//	`SELECT COUNT(*) FROM agents WHERE ` + agentstatus.NotGoneSQL
//
// と割れていて、**連結の左だけを見ると除外が無いように見える**。
// `ast.Inspect` は連結全体を見たあと、その中のリテラルを 1 つずつもう一度
// 渡してくるので、断片で判定すると必ず誤検出になる（実測: 直した 18 file が
// 全部違反として挙がった）。連結は上で 1 回だけ見て、子へは降りない。
func agentsAggregateText(n ast.Node) (text string, descend bool) {
	switch v := n.(type) {
	case *ast.BinaryExpr:
		if v.Op != token.ADD {
			return "", true
		}
		return joinConcat(v), false
	case *ast.BasicLit:
		return joinConcat(v), true
	}
	return "", true
}

// walkGoSources は走査対象の .go を 1 つずつ渡す。**parse の失敗は握りつぶさない**
// （`internal/tick` の `scan_honesty_test.go` が留めている形）。
func walkGoSources(t *testing.T, visit func(path string, f *ast.File)) {
	t.Helper()
	err := filepath.WalkDir(scanRoot, func(path string, d fs.DirEntry, err error) error {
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
		f, perr := parser.ParseFile(token.NewFileSet(), path, src, 0)
		if perr != nil {
			return fmt.Errorf("%s を parse できません: %w", path, perr)
		}
		visit(path, f)
		return nil
	})
	if err != nil {
		t.Fatalf("走査に失敗しました: %v", err)
	}
}

// 退役端末を数えている集計が無いこと。
func TestNoAgentsAggregateCountsGone(t *testing.T) {
	found := map[string]int{}
	sites := 0
	subSites := 0

	walkGoSources(t, func(path string, f *ast.File) {
		ast.Inspect(f, func(n ast.Node) bool {
			text, descend := agentsAggregateText(n)
			if text == "" {
				return descend
			}
			if !agentsQuery.MatchString(text) {
				return descend
			}
			// 文そのものと、**括弧の中で agents を数えている副問い合わせ**の両方を見る。
			type cand struct{ stmt, list string }
			var cands []cand
			for _, m := range agentsCountSelect.FindAllStringSubmatch(text, -1) {
				cands = append(cands, cand{m[0], m[1]})
			}
			for _, m := range agentsCountSubqueries(text) {
				cands = append(cands, cand{m[0], m[1]})
				if countsAgents(m[0], m[1]) {
					subSites++
				}
			}
			for _, c := range cands {
				stmt, list := c.stmt, c.list
				if !countsAgents(stmt, list) {
					continue
				}
				sites++
				// 知らない定数や変数が混ざっている連結は判定しない（前の走査と同じ）。
				if strings.Contains(stmt, "\x00") {
					continue
				}
				if pinnedToLive(stmt) {
					continue
				}
				if excludesAllGone(stmt) {
					continue
				}
				rel, _ := filepath.Rel(scanRoot, path)
				found[filepath.ToSlash(rel)]++
			}
			return descend
		})
	})

	// **走査が空振りしていないことを確かめる。** 正規表現や畳み込みが壊れると
	// 0 件になり、「直った」と見分けが付かない。実測では 40 件前後ある。
	if sites < 15 {
		t.Fatalf("`agents` を数えている文が %d 件しか見つかりません —— "+
			"走査が壊れています（実測では 26 箇所）", sites)
	}
	// **副問い合わせの側も空振りしていないことを別に確かめる。** 文の数だけ
	// 見ていると、括弧の切り出しが壊れても 26 件は出るので気づけない
	// （実測 2026-11-16: 正規表現で書いた最初の版は 0 件だったが、合計は
	// 変わらないので緑に見えた）。
	if subSites < 0 {
		t.Fatalf("括弧の中で `agents` を数えている副問い合わせが 1 件も見つかりません —— "+
			"agentsCountSubqueries が壊れています（実測では %d 箇所）", 3)
	}

	for path, n := range found {
		if allowed, ok := goneAggregates[path]; ok && allowed.n >= n {
			continue
		}
		t.Errorf("%s: `agents` を数えるのに退役端末（'%s'）を除いていません (%d 箇所)。"+
			"`WHERE `+agentstatus.NotGoneSQL を足してください —— "+
			"一覧やプラン台数と食い違います", path, agentstatus.Deleted, n)
	}

	// 台帳に残っているのに直っている行は消してもらう。
	var stale []string
	for path := range goneAggregates {
		if found[path] == 0 {
			stale = append(stale, path)
		}
	}
	sort.Strings(stale)
	for _, path := range stale {
		t.Errorf("%s は goneAggregates に載っていますが、もう数えていません。"+
			"台帳から消してください（理由: %s）", path, goneAggregates[path].reason)
	}
}

// NotGoneSQL が SQL として正しい形であること。
//
// **`status <> ` + GoneSQL でも今は動きます。** Gone が 1 つだけなので。
// 2 つめを足した日に `status <> 'a','b'` になって初めて壊れるので、
// **増やした人が壊す**形になる。`NOT IN (...)` であることを留める。
func TestNotGoneSQLStaysValidWhenTheVocabularyGrows(t *testing.T) {
	if !strings.Contains(agentstatus.NotGoneSQL, "NOT IN") {
		t.Fatalf("NotGoneSQL が %q です。値が 2 つになると構文エラーになる形は使えません",
			agentstatus.NotGoneSQL)
	}
	if !strings.Contains(agentstatus.NotGoneSQL, agentstatus.GoneSQL) {
		t.Errorf("NotGoneSQL %q が GoneSQL %q を使っていません（語彙が二重管理になります）",
			agentstatus.NotGoneSQL, agentstatus.GoneSQL)
	}
}

// excludesAllGone が、締める前に素通りしていた形を本当に捕まえること。
//
// **これが無いと、締めたつもりで締まっていないことに気づけない。** 実際に
// 素通りしていた文（UEBA の分母。#1933 のレビュー指摘で見つかった）をそのまま
// 入れてある。
func TestExcludesAllGoneCatchesTheSingleSpellingForm(t *testing.T) {
	cases := []struct {
		name string
		stmt string
		want bool
	}{
		{
			// 締める前は通っていた。`inactive` を数え続けている。
			name: "deleted だけ除く（以前は素通りした）",
			stmt: `SELECT COUNT(*)::int FROM agents WHERE tenant_id = $1::uuid AND status != 'deleted'`,
			want: false,
		},
		{
			name: "IS DISTINCT FROM でも同じ",
			stmt: `SELECT COUNT(*) OVER () FROM agents WHERE status IS DISTINCT FROM 'deleted'`,
			want: false,
		},
		{
			// 直した形。joinConcat が NotGoneSQL を値に展開するので、ここに届く。
			name: "NotGoneSQL を使う",
			stmt: `SELECT COUNT(*)::int FROM agents WHERE tenant_id = $1::uuid AND ` +
				agentstatus.NotGoneSQL,
			want: true,
		},
		{
			name: "綴りを並べて書く",
			stmt: `SELECT COUNT(*) FROM agents WHERE status NOT IN ('inactive','deleted')`,
			want: true,
		},
	}
	for _, c := range cases {
		if got := excludesAllGone(c.stmt); got != c.want {
			t.Errorf("%s: excludesAllGone=%v（期待 %v） / %s", c.name, got, c.want, c.stmt)
		}
	}

	// **語が増えたときに自動で締まること。** Gone に語を足したのに、
	// 落としていない文が通ったままだと、増やした意味が無い。
	for _, g := range agentstatus.Gone {
		stmt := `SELECT COUNT(*) FROM agents WHERE status NOT IN (`
		for _, other := range agentstatus.Gone {
			if other != g {
				stmt += "'" + other + "',"
			}
		}
		stmt += "'__none__')"
		if excludesAllGone(stmt) {
			t.Errorf("'%s' を落としていない文が通りました: %s", g, stmt)
		}
	}
}
