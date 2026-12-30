package rulebundle

import (
	"regexp"
	"sort"
	"strings"
)

// 一式の中で、参照先のルールが参照する側より先に来るよう並べる。
//
// **端末は一式を YARA の順に 1 本の文字列へ連結して読み、先に定義された
// ルールしか参照できない**（agent の rulebundle.RuleText と
// scanner.parseYARAText。本物の YARA も前方参照を許さない）。名前順のまま
// 配ると、参照先が名前順で後ろに来るルールは端末で「知らない識別子
// （未定義のルール）」となって読み込まれず、画面に「未評価」として出る。
// 2026-12-07 の実測で、Yara-Rules/rules の取り込み 7 ディレクトリには
// 公開ルール同士の参照が 40 本余りあり、ほとんどが参照先を後ろに持っていた
// （APT9002 → APT9002Code のように、本体の名前が部品の名前の接頭辞になる形）。
//
// 直す場所を端末ではなくここにした理由:
//
//   - 一式が正しい YARA のままになる（どの順に連結しても読める並びを配る）
//   - 配布済みの端末にそのまま効く。端末の版の計算は名前順に並べ直して
//     から数えるので、配る順を変えても版の検査は通る（並べ替えを導入済みの
//     端末へ届けるため、並べ替えたときは目印のルールで版を変える。Build）
//   - 端末側で前方参照を解くと、走査器の作り直し（#2265）と版の配布が要る
//
// 参照の無いルールは名前順のまま動かさない（差分を読みやすく保つ）。参照先は、
// それを最初に参照するルールの直前へ引き上げる。

// orderByReference returns rules (already sorted by name) reordered so that
// every referenced rule precedes the rules that reference it, plus the
// reference cycles that no order can satisfy.
func orderByReference(sorted []Rule) ([]Rule, [][]string) {
	// 定義している名前 → 行。同じ行に載せた private rule（取り込みの
	// EDR_YARA_INLINE_PRIVATE_RULES=1）も名前として数えるが、自分の行の中で
	// 片付く参照は辺にしない。複数の行が同じ名前を定義していたら、名前順で
	// 最初の行を参照先にする。
	owner := map[string]int{}
	declared := make([]map[string]bool, len(sorted))
	for i, r := range sorted {
		declared[i] = map[string]bool{}
		for _, n := range declaredRules(r.Content) {
			declared[i][n] = true
			if _, ok := owner[n]; !ok {
				owner[n] = i
			}
		}
	}

	deps := make([][]int, len(sorted))
	for i, r := range sorted {
		seen := map[int]bool{}
		for _, n := range conditionIdents(r.Content) {
			if declared[i][n] {
				continue
			}
			j, ok := owner[n]
			if !ok || j == i || seen[j] {
				continue
			}
			seen[j] = true
			deps[i] = append(deps[i], j)
		}
		sort.Ints(deps[i])
	}

	const (
		unvisited = iota
		visiting
		done
	)
	state := make([]int, len(sorted))
	out := make([]Rule, 0, len(sorted))
	var cycles [][]string
	var stack []int
	var visit func(i int)
	visit = func(i int) {
		state[i] = visiting
		stack = append(stack, i)
		for _, j := range deps[i] {
			switch state[j] {
			case unvisited:
				visit(j)
			case visiting:
				// stack の j から i までが循環。どの順でも解けないので、
				// 辺を切って（ルールは落とさずに）名前を報告する。
				var c []string
				for k := len(stack) - 1; k >= 0; k-- {
					c = append(c, sorted[stack[k]].Name)
					if stack[k] == j {
						break
					}
				}
				sort.Strings(c)
				cycles = append(cycles, c)
			}
		}
		stack = stack[:len(stack)-1]
		state[i] = done
		out = append(out, sorted[i])
	}
	for i := range sorted {
		if state[i] == unvisited {
			visit(i)
		}
	}
	return out, cycles
}

// reForLoopVars は `for any i in` `for all k, v in` のループ変数を拾う。
// `for any of ($a*)` は in が無いので当たらない。
var reForLoopVars = regexp.MustCompile(`^for\s+(?:any|all|none|\d+%?)\s+([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s+in\b`)

var reDeclaredRule = regexp.MustCompile(`^(?:(?:private|global)\s+)*rule\s+([A-Za-z_]\w*)`)

// declaredRules returns the names of the rules defined in content.
func declaredRules(content string) []string {
	var out []string
	for _, t := range condTokens(content, false) {
		if t.ruleName != "" {
			out = append(out, t.ruleName)
		}
	}
	return out
}

// conditionIdents returns the bare identifiers that appear in the condition
// sections of content: names that may refer to another rule.
func conditionIdents(content string) []string {
	var out []string
	for _, t := range condTokens(content, true) {
		if t.ident != "" {
			out = append(out, t.ident)
		}
	}
	return out
}

type condToken struct {
	ruleName string // rule の見出し
	ident    string // condition 節の裸の識別子
}

// condTokens は本文を字句として読み、ルールの見出しと、condition 節の
// 裸の識別子を返す。
//
// 参照でないもの —— 文字列・コメント・正規表現・メタの値、`$x` `#x` `@x` `!x`
// の文字列名、`pe.x` のようなモジュールの項目 —— は拾わない。拾うと関係の無い
// ルールが前へ動き、偽の循環を報告する。
func condTokens(s string, wantIdents bool) []condToken {
	var out []condToken
	inCond := false
	prevSig := byte(0) // 直前の空白でない文字（正規表現と割り算の見分け・修飾の判定）
	prevWord := ""     // 直前の語（matches の後ろの / は正規表現）
	// for … in のループ変数（ルールごと）。端末の走査器はこれをルール参照より
	// 先に解決する（scanner の vars）ので、同じ名前のルールがあっても参照ではない。
	loopVars := map[string]bool{}
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '/' && i+1 < len(s) && s[i+1] == '/':
			for i < len(s) && s[i] != '\n' {
				i++
			}
			continue
		case c == '/' && i+1 < len(s) && s[i+1] == '*':
			end := indexFrom(s, "*/", i+2)
			if end < 0 {
				return out
			}
			i = end + 2
			continue
		case c == '"':
			i = skipQuoted(s, i, '"')
			prevSig = '"'
			continue
		case c == '/' && (!isOperandEnd(prevSig) || prevWord == "matches"):
			// 正規表現（`= /.../` や `matches /.../`）。割り算は値の後ろにしか来ない。
			i = skipQuoted(s, i, '/')
			prevSig = '/'
			continue
		case c >= '0' && c <= '9':
			// 数（0x5A4D・10KB）。後ろの英字を識別子と読まない。
			for i < len(s) && isIdentChar(s[i]) {
				i++
			}
			prevSig = '0'
			continue
		case isIdentStart(c):
			j := i + 1
			for j < len(s) && isIdentChar(s[j]) {
				j++
			}
			word := s[i:j]
			switch {
			case word == "rule" || word == "private" || word == "global":
				if m := reDeclaredRule.FindStringSubmatch(s[i:]); m != nil {
					out = append(out, condToken{ruleName: m[1]})
					inCond = false
					loopVars = map[string]bool{}
					i += len(m[0])
					prevSig = 'a'
					continue
				}
			case word == "condition" && j < len(s) && nextNonSpace(s, j) == ':':
				inCond = true
			case word == "meta" || word == "strings":
				if nextNonSpace(s, j) == ':' {
					inCond = false
				}
			case word == "for" && inCond:
				if m := reForLoopVars.FindStringSubmatch(s[i:]); m != nil {
					for _, v := range strings.Split(m[1], ",") {
						loopVars[strings.TrimSpace(v)] = true
					}
				}
			default:
				if wantIdents && inCond && !loopVars[word] && !isQualified(prevSig) && nextNonSpace(s, j) != '.' {
					out = append(out, condToken{ident: word})
				}
			}
			i = j
			prevSig = 'a'
			prevWord = word
			continue
		case c == '}':
			if inCond {
				inCond = false
			}
		}
		if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
			prevSig = c
		}
		i++
	}
	return out
}

// isQualified は直前の文字が、続く識別子を文字列名・モジュールの項目にするか。
func isQualified(prev byte) bool {
	return prev == '$' || prev == '#' || prev == '@' || prev == '!' || prev == '.'
}

// isOperandEnd は直前の文字が値の終わりか（そうなら次の / は割り算）。
func isOperandEnd(prev byte) bool {
	return prev == 'a' || prev == ')' || prev == ']' || prev == '"' || (prev >= '0' && prev <= '9')
}

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func isIdentChar(c byte) bool { return isIdentStart(c) || (c >= '0' && c <= '9') }

func nextNonSpace(s string, i int) byte {
	for ; i < len(s); i++ {
		if c := s[i]; c != ' ' && c != '\t' && c != '\r' && c != '\n' {
			return c
		}
	}
	return 0
}

func skipQuoted(s string, i int, q byte) int {
	for i++; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case q:
			return i + 1
		case '\n':
			return i
		}
	}
	return i
}

func indexFrom(s, sub string, from int) int {
	for k := from; k+len(sub) <= len(s); k++ {
		if s[k:k+len(sub)] == sub {
			return k
		}
	}
	return -1
}
