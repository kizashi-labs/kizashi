package scanner

import (
	"fmt"
	"strconv"
	"strings"
)

// yara_lex.go は YARA のルール文を字句に分ける。
//
// 以前の解析器は行単位で、条件を文字列のまま持っていた。そのため
// 「uint16(0) == 0x5a4d and 1 of them」の末尾だけを見て「N of them」と読み、
// N の読み取りに失敗して n=0（常に真）にしていた。字句に分けてから構文で
// 読めば、知らない構文は「知らない」と分かる。

type tokKind int

const (
	tEOF      tokKind = iota
	tIdent            // rule, and, filesize, uint16, 名前 …
	tStringID         // $a, $a*, $, $*
	tCount            // #a
	tOffset           // @a
	tLength           // !a（未対応。字句としてだけ持つ）
	tNumber           // 10, 0x1F, 330KB
	tText             // "…"（エスケープを解いたバイト列）
	tRegex            // /…/is
	tHex              // { … }（文字列定義の右辺。中身は生のまま）
	tPunct            // ( ) { } : = == != < <= > >= .. , + - * \ % & | ^ ~ << >> [ ] .
	tErr              // 字句として読めなかったもの
	tBoundary         // 一式の行の境（RuleBoundary）。ルールはこれをまたがない
)

// RuleBoundary は一式の行と行の間の境（rulebundle.RuleBoundary と同じ文字列）。
//
// 一式は 1 本の文字列に連結して読むので、1 つの行の誤り（開いた `/*`・閉じない
// hex の `{`）が後ろの行を飲み込める。2026-12-08 には packers の Borland の行が
// 開いた `/*` で終わっていて、後ろの 181 本の見出しが次の `*/` まで黙って注記に
// なった（SharedStrings が消え、参照する LURK0・CCTV0 が未評価になった）。
// 境は YARA としても正しい注記なので、境をまたぐ注記はここで閉じる。字句解析は
// 境を tBoundary にして、境をまたいだものを誤り（tErr）として残す。
const RuleBoundary = "/* edr:rule-boundary */"

type token struct {
	kind tokKind
	text string // 識別子・記号・正規表現の本体・hex の中身・誤りの説明
	num  int64  // tNumber
	raw  []byte // tText
	re   string // tRegex の修飾（i, s）
}

func (t token) is(kind tokKind, text string) bool { return t.kind == kind && t.text == text }

func (t token) String() string {
	switch t.kind {
	case tEOF:
		return "（終わり）"
	case tText:
		return strconv.Quote(string(t.raw))
	case tNumber:
		return strconv.FormatInt(t.num, 10)
	case tRegex:
		return "/" + t.text + "/" + t.re
	case tHex:
		return "{" + t.text + "}"
	case tBoundary:
		return "（一式の行の境）"
	}
	return t.text
}

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isIdentChar(c byte) bool { return isIdentStart(c) || (c >= '0' && c <= '9') }

// lexYARA は全文を字句に分ける。読めない箇所は tErr にして先へ進む
// （1 本のルールの誤りで、後ろのルールまで読めなくしないため）。
func lexYARA(src string) []token {
	var toks []token
	i, n := 0, len(src)
	prevIsAssign := func() bool {
		return len(toks) > 0 && toks[len(toks)-1].is(tPunct, "=")
	}
	for i < n {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v':
			i++
		case strings.HasPrefix(src[i:], "//"):
			for i < n && src[i] != '\n' {
				i++
			}
		case strings.HasPrefix(src[i:], RuleBoundary):
			toks = append(toks, token{kind: tBoundary})
			i += len(RuleBoundary)
		case strings.HasPrefix(src[i:], "/*"):
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				toks = append(toks, token{kind: tErr, text: "閉じていない /* コメント"})
				i = n
			} else if next := i + 2 + end + 2; strings.HasSuffix(src[i:next], RuleBoundary) {
				// 注記の終わりが境の `*/` だった＝この行の中で閉じていない。
				// 黙って閉じず、行の外の誤りとして数える（後ろの行は読める）。
				toks = append(toks, token{kind: tErr, text: "閉じていない /* コメント（一式の行の終わりまで）"},
					token{kind: tBoundary})
				i = next
			} else {
				i = next
			}
		case c == '/' && prevIsAssign():
			// 正規表現。終わりはエスケープされていない '/'。
			j := i + 1
			var b strings.Builder
			closed := false
			for j < n {
				if src[j] == '\\' && j+1 < n {
					b.WriteByte(src[j])
					b.WriteByte(src[j+1])
					j += 2
					continue
				}
				if src[j] == '/' {
					closed = true
					break
				}
				if src[j] == '\n' {
					break
				}
				b.WriteByte(src[j])
				j++
			}
			if !closed {
				toks = append(toks, token{kind: tErr, text: "閉じていない正規表現"})
				i = j
				continue
			}
			j++
			k := j
			for k < n && (src[k] == 'i' || src[k] == 's') {
				k++
			}
			toks = append(toks, token{kind: tRegex, text: b.String(), re: src[j:k]})
			i = k
		case c == '{' && prevIsAssign():
			end := strings.IndexByte(src[i+1:], '}')
			// 境を探すのは閉じ括弧の手前まで（文字列の終わりまで探すと、境の無い
			// 大きな文字列で hex ごとに全体を走って二乗になる）。
			scope := src[i+1:]
			if end >= 0 {
				scope = scope[:end]
			}
			if b := strings.Index(scope, RuleBoundary); b >= 0 {
				// 閉じる `}` が次の行にしか無い。境の手前で止める。
				toks = append(toks, token{kind: tErr, text: "閉じていない hex 文字列"})
				i += 1 + b
				continue
			}
			if end < 0 {
				toks = append(toks, token{kind: tErr, text: "閉じていない hex 文字列"})
				i = n
				continue
			}
			toks = append(toks, token{kind: tHex, text: src[i+1 : i+1+end]})
			i += 1 + end + 1
		case c == '"':
			raw, next, err := lexText(src, i)
			if err != nil {
				toks = append(toks, token{kind: tErr, text: err.Error()})
			} else {
				toks = append(toks, token{kind: tText, raw: raw})
			}
			i = next
		case c == '$' || c == '#' || c == '@' || (c == '!' && i+1 < n && isIdentStart(src[i+1])):
			j := i + 1
			for j < n && isIdentChar(src[j]) {
				j++
			}
			kind := map[byte]tokKind{'$': tStringID, '#': tCount, '@': tOffset, '!': tLength}[c]
			if c == '$' && j < n && src[j] == '*' {
				j++
			}
			toks = append(toks, token{kind: kind, text: src[i:j]})
			i = j
		case c >= '0' && c <= '9':
			j := i
			if strings.HasPrefix(src[i:], "0x") || strings.HasPrefix(src[i:], "0X") {
				j += 2
				for j < n && strings.IndexByte("0123456789abcdefABCDEF", src[j]) >= 0 {
					j++
				}
			} else {
				for j < n && src[j] >= '0' && src[j] <= '9' {
					j++
				}
			}
			v, err := strconv.ParseInt(src[i:j], 0, 64)
			if err != nil {
				toks = append(toks, token{kind: tErr, text: fmt.Sprintf("数値を読めません: %q", src[i:j])})
				i = j
				continue
			}
			switch {
			case strings.HasPrefix(src[j:], "KB"):
				v *= 1024
				j += 2
			case strings.HasPrefix(src[j:], "MB"):
				v *= 1024 * 1024
				j += 2
			}
			if j < n && isIdentChar(src[j]) {
				// 1.5 や 10GB のような、ここでは扱わない数値
				k := j
				for k < n && isIdentChar(src[k]) {
					k++
				}
				toks = append(toks, token{kind: tErr, text: fmt.Sprintf("数値を読めません: %q", src[i:k])})
				i = k
				continue
			}
			toks = append(toks, token{kind: tNumber, num: v, text: src[i:j]})
			i = j
		case isIdentStart(c):
			j := i
			for j < n && isIdentChar(src[j]) {
				j++
			}
			toks = append(toks, token{kind: tIdent, text: src[i:j]})
			i = j
		default:
			matched := false
			for _, op := range []string{"==", "!=", "<=", ">=", "<<", ">>", ".."} {
				if strings.HasPrefix(src[i:], op) {
					toks = append(toks, token{kind: tPunct, text: op})
					i += 2
					matched = true
					break
				}
			}
			if matched {
				continue
			}
			if strings.IndexByte("(){}:=<>,+-*\\%&|^~[].", c) >= 0 {
				toks = append(toks, token{kind: tPunct, text: string(c)})
			} else {
				toks = append(toks, token{kind: tErr, text: fmt.Sprintf("読めない文字 %q", c)})
			}
			i++
		}
	}
	return append(toks, token{kind: tEOF})
}

// lexText reads a "…" literal starting at src[start] (the opening quote).
// YARA のエスケープは \" \\ \t \n \r \xHH だけ。
func lexText(src string, start int) ([]byte, int, error) {
	var out []byte
	i := start + 1
	for i < len(src) {
		c := src[i]
		switch c {
		case '"':
			return out, i + 1, nil
		case '\n':
			return nil, i, fmt.Errorf("閉じていない文字列")
		case '\\':
			if i+1 >= len(src) {
				return nil, len(src), fmt.Errorf("閉じていない文字列")
			}
			switch e := src[i+1]; e {
			case '"', '\\':
				out = append(out, e)
				i += 2
			case 't':
				out = append(out, '\t')
				i += 2
			case 'n':
				out = append(out, '\n')
				i += 2
			case 'r':
				out = append(out, '\r')
				i += 2
			case 'x':
				if i+3 < len(src) {
					if v, err := strconv.ParseUint(src[i+2:i+4], 16, 8); err == nil {
						out = append(out, byte(v))
						i += 4
						continue
					}
				}
				return nil, skipToQuote(src, i), fmt.Errorf("読めない \\x エスケープ")
			default:
				return nil, skipToQuote(src, i), fmt.Errorf("未対応のエスケープ \\%c", e)
			}
		default:
			out = append(out, c)
			i++
		}
	}
	return nil, len(src), fmt.Errorf("閉じていない文字列")
}

// skipToQuote returns the index just past the closing quote of the literal
// containing src[i], so lexing can continue after a bad escape.
func skipToQuote(src string, i int) int {
	for i < len(src) && src[i] != '\n' {
		if src[i] == '\\' {
			i += 2
			continue
		}
		if src[i] == '"' {
			return i + 1
		}
		i++
	}
	return i
}
