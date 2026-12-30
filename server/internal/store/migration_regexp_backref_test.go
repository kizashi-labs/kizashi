package store

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// migration の `regexp_replace` の置換文字列が、その式の正規表現に無い群を
// 参照していないことを確かめる。
//
// ★★**PostgreSQL は存在しない後方参照を誤りとして返さない。空へ落とす。**
// だから「置換は走ったが、入れたはずの文字が入っていない」という形で静かに
// 壊れる。
//
// **実測 (2026-12-02、572 を書いているとき)**: 3 段の `regexp_replace` に
// 同じ `'\1__set__\3'` を渡した。1 段目は綴りの alternation を捕獲していて
// 群が 3 つあるが、2 段目・3 段目は 2 つしか無い。結果、**閉じ引用符が
// 消えて JSON が壊れ**、`"webhook_url":"__set__,` と次の項目へなだれ込んだ。
//
// 気づいたのは**実データに当てて「伏せ切れていない 8 文字」を数えたから**で、
// `go build`・`gofmt`・`staticcheck` はどれも何も言わなかった。SQL の文字列
// リテラルの中なので、Go の道具からは見えない。
func TestMigrationRegexpReplaceBackrefsExist(t *testing.T) {
	dir := migrationsDirForTest(t)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("migrations を読めません: %v", err)
	}

	checked, files := 0, 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		files++
		path := filepath.Join(dir, e.Name())
		code, err := srcscan.ReadCode(path)
		if err != nil {
			// **読めないことを「指摘なし」と混ぜない。**
			t.Errorf("%s を読めません: %v", e.Name(), err)
			continue
		}
		for _, call := range findRegexpReplaceCalls(code) {
			checked++
			groups := countCaptureGroups(call.pattern)
			for _, ref := range backrefNumbers(call.replacement) {
				if ref > groups {
					t.Errorf("%s: regexp_replace の置換が存在しない群 \\%d を参照しています"+
						"（正規表現の捕獲群は %d 個）。PostgreSQL は誤りを返さず空に落とすので、"+
						"置換は走ったのに文字が入りません。\n  正規表現: %s\n  置換: %s",
						e.Name(), ref, groups, call.pattern, call.replacement)
				}
			}
		}
	}

	// 探し方が壊れて 0 件を検査して緑になるのを止める。
	if files < 300 {
		t.Fatalf("migration が %d 本しか見えていません。探し方が壊れています", files)
	}
	if checked < 3 {
		t.Fatalf("regexp_replace の呼びが %d 件しか見えていません。"+
			"572 だけで 3 件あるので、抜き出しが壊れています", checked)
	}
}

func migrationsDirForTest(t *testing.T) string {
	t.Helper()
	for _, p := range []string{"../../migrations", "../../../migrations"} {
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			return p
		}
	}
	t.Fatal("migrations ディレクトリが見つかりません")
	return ""
}

type regexpReplaceCall struct{ pattern, replacement string }

// findRegexpReplaceCalls は `regexp_replace(a, pattern, replacement[, flags])` の
// 2 番目と 3 番目の引数を、どちらも文字列リテラルのときだけ返す。
//
// 入れ子（`regexp_replace(regexp_replace(...), ...)`）を正しく分けるため、
// 括弧の深さと文字列リテラルを見ながら上の階層のカンマだけで区切る。
func findRegexpReplaceCalls(sql string) []regexpReplaceCall {
	var out []regexpReplaceCall
	low := strings.ToLower(sql)
	const needle = "regexp_replace("
	for i := 0; ; {
		j := strings.Index(low[i:], needle)
		if j < 0 {
			return out
		}
		start := i + j + len(needle)
		args, _ := splitTopLevelArgs(sql, start)
		// ★**閉じ括弧の先へ飛ばさない。** 飛ばすと入れ子の内側の呼びを
		// まるごと読み飛ばす（572 は 3 段の入れ子で、外側 1 件しか見えなく
		// なっていた）。開き括弧の直後から次を探せば内側も順に出てくる。
		i = start
		if len(args) >= 3 {
			p, pok := sqlLiteral(args[1])
			r, rok := sqlLiteral(args[2])
			if pok && rok {
				out = append(out, regexpReplaceCall{pattern: p, replacement: r})
			}
		}
	}
}

// splitTopLevelArgs は開き括弧の直後 from から、対応する閉じ括弧までの
// 引数を上の階層のカンマで分けて返す。戻り値の第 2 は閉じ括弧の次の位置。
func splitTopLevelArgs(s string, from int) ([]string, int) {
	depth := 0
	inStr := false
	argStart := from
	var args []string
	for i := from; i < len(s); i++ {
		c := s[i]
		if inStr {
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' { // '' は literal の '
					i++
					continue
				}
				inStr = false
			}
			continue
		}
		switch c {
		case '\'':
			inStr = true
		case '(':
			depth++
		case ')':
			if depth == 0 {
				args = append(args, s[argStart:i])
				return args, i + 1
			}
			depth--
		case ',':
			if depth == 0 {
				args = append(args, s[argStart:i])
				argStart = i + 1
			}
		}
	}
	return args, len(s)
}

// sqlLiteral は引数が単一の文字列リテラルなら中身を返す。
func sqlLiteral(arg string) (string, bool) {
	a := strings.TrimSpace(arg)
	if len(a) < 2 || a[0] != '\'' || a[len(a)-1] != '\'' {
		return "", false
	}
	inner := a[1 : len(a)-1]
	if strings.Contains(strings.ReplaceAll(inner, "''", ""), "'") {
		return "", false // リテラル 1 つではない（連結など）
	}
	return strings.ReplaceAll(inner, "''", "'"), true
}

// countCaptureGroups は POSIX ERE の捕獲群の数を返す（`\(` と `(?` は数えない）。
func countCaptureGroups(pattern string) int {
	n := 0
	for i := 0; i < len(pattern); i++ {
		if pattern[i] == '\\' {
			i++ // 次の 1 文字はエスケープ
			continue
		}
		if pattern[i] == '[' {
			// 文字クラスの中の括弧は群ではない（`[[:space:]]` を含む）
			for i++; i < len(pattern); i++ {
				if pattern[i] == '\\' {
					i++
					continue
				}
				if pattern[i] == ']' {
					break
				}
			}
			continue
		}
		if pattern[i] == '(' && !(i+1 < len(pattern) && pattern[i+1] == '?') {
			n++
		}
	}
	return n
}

// backrefNumbers は置換文字列の `\N` を集める。
func backrefNumbers(replacement string) []int {
	var out []int
	for i := 0; i < len(replacement); i++ {
		if replacement[i] != '\\' || i+1 >= len(replacement) {
			continue
		}
		next := replacement[i+1]
		if next == '\\' {
			i++ // `\\` はリテラルの backslash
			continue
		}
		if next >= '0' && next <= '9' {
			if n, err := strconv.Atoi(string(next)); err == nil {
				out = append(out, n)
			}
			i++
		}
	}
	return out
}

// 抜き出しそのものが正しいことを、作った壊れ方で確かめる。
// **この検査が無いと、抜き出しが 0 件を返しても上の検査は緑になる。**
func TestTheBackrefScannerFindsTheBugItWasWrittenFor(t *testing.T) {
	// 572 を書いたときの壊れ方そのもの。2 段目に群は 2 つしか無い。
	broken := `SET x = regexp_replace(regexp_replace(y, '("[^"]*(?:a|b)[^"]*")[^"]+(")', '\1__set__\2', 'gi'), ` +
		`'("[^"]*hook_url[^"]*"[[:space:]]*:[[:space:]]*")[^"]+(")', '\1__set__\3', 'gi')`

	calls := findRegexpReplaceCalls(broken)
	if len(calls) != 2 {
		t.Fatalf("入れ子の 2 件を分けられていません（%d 件）: %+v", len(calls), calls)
	}

	var found bool
	for _, c := range calls {
		g := countCaptureGroups(c.pattern)
		for _, r := range backrefNumbers(c.replacement) {
			if r > g {
				found = true
			}
		}
	}
	if !found {
		t.Error("作った壊れ方（\\3 なのに群が 2 つ）を見つけられていません。" +
			"抜き出しか群の数え方が壊れています")
	}

	// 正しい形を誤って咎めないこと。
	ok := `regexp_replace(x, '([[:space:]]+)(a)', '\1\2', 'g')`
	for _, c := range findRegexpReplaceCalls(ok) {
		g := countCaptureGroups(c.pattern)
		for _, r := range backrefNumbers(c.replacement) {
			if r > g {
				t.Errorf("正しい形を咎めています: 群 %d, 参照 \\%d\n%s", g, r, c.pattern)
			}
		}
	}

	// `[[:space:]]` の括弧を群と数えていないこと（数えると上限が緩む）。
	if got := countCaptureGroups(`([[:space:]]*)(x)`); got != 2 {
		t.Errorf("文字クラスの中を群と数えています: %d（期待 2）", got)
	}
	if got := countCaptureGroups(`\(not a group\)(x)`); got != 1 {
		t.Errorf("エスケープした括弧を群と数えています: %d（期待 1）", got)
	}
}
