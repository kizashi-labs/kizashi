package scanner

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// yara_parse.go はルール文を構文として読み、扱えないものは「読み込まない」に倒す。
//
// ★知らない構文を「一致」にしないこと。2026-12-06、RHEL の検証端末の手動スキャンで
// 188 ファイルの全部に同じ 18 本が一致した。条件の「<前置き> and N of them」を
// 末尾だけで「N of them」と読み、N の読み取りに失敗して n=0（＝常に真）にしていた
// のと、読めない hex 文字列を黙って捨てて「all of them」を「0 本中 0 本」（＝真）に
// していたのが原因だった。いまは:
//
//	読める構文         評価する
//	読めない構文       そのルールを読み込まず、名前と理由を Skipped() に残す
//
// 扱う構文は「and / or / not」「( )」「true / false」「$a」「$a at N」
// 「$a in (N..M)」「#a」「@a[i]」「any / all / none / N / N% of them / ($a*, $b)」
// 「filesize」「uint8/16/32(…)」「int8/16/32(…)」と big-endian 版、
// 四則・ビット演算・比較、先に定義したルールの参照（private rule 含む）。
// モジュール（pe. / math. …）・for・文字列の xor / base64 修飾などは扱わない。

// SkippedRule is a rule that was not loaded because the scanner cannot
// evaluate it faithfully. It is counted rather than loaded so that an
// unsupported construct never turns into "matches every file".
type SkippedRule struct {
	Name   string
	Reason string
}

type ruleParser struct {
	toks []token
	pos  int
	// 参照できるルール名（この呼び出しより前に読み込んだものと、この文の中で
	// 先に定義されたもの）。YARA も前方参照を許さない。
	known map[string]bool
	// 読み込んだ定義・読み込めなかった定義の字句の指紋（名前 → 指紋）。
	// 同じ名前・同じ本文の再定義を見分ける（errIdenticalRedefinition）。
	loadedFP  map[string]string
	skippedFP map[string]string
	lastFP    string
	// for … of の本体の中（「$」「#」「@」が今の文字列を指す）
	inForOf int
	// for … i in の変数
	vars map[string]bool
}

func (p *ruleParser) peek() token { return p.toks[p.pos] }
func (p *ruleParser) peekAt(k int) token {
	if p.pos+k < len(p.toks) {
		return p.toks[p.pos+k]
	}
	return p.toks[len(p.toks)-1]
}
func (p *ruleParser) next() token {
	t := p.toks[p.pos]
	// 一式の行の境（tBoundary）は終わりと同じに止まる。越えるのは
	// parseYARAText の一番外の繰り返しだけ（ルールが境をまたがないように）。
	if t.kind != tEOF && t.kind != tBoundary {
		p.pos++
	}
	return t
}

// atEnd は、ルールの終わりとして扱う字句（終わり・一式の行の境）か。
func (t token) atEnd() bool { return t.kind == tEOF || t.kind == tBoundary }

// parseYARAText parses every rule in text. Rules that cannot be evaluated
// faithfully are returned in skipped instead of rules; the error is reserved
// for nothing at present (kept for the LoadRules signature).
//
// known は先に読み込んだルールの名前 → 字句の指紋（同じ本文の再定義を見分ける）。
func parseYARAText(text string, known map[string]string) (rules []*yaraRule, skipped []SkippedRule) {
	p := &ruleParser{toks: lexYARA(text), known: map[string]bool{},
		loadedFP: map[string]string{}, skippedFP: map[string]string{}}
	// 直前に見出しを読んだルールの名前。ルールの外の誤り（境まで開いた /* など）を
	// どの行が出したかを、名前で辿れるようにする。
	prev := ""
	for k, fp := range known {
		p.known[k] = true
		p.loadedFP[k] = fp
	}
	for p.peek().kind != tEOF {
		t := p.peek()
		switch {
		case t.kind == tBoundary:
			p.pos++
			continue
		case t.is(tIdent, "import"):
			p.next()
			if p.peek().kind == tText {
				p.next()
			}
			continue
		case t.is(tIdent, "include"):
			p.next()
			name := "include"
			if p.peek().kind == tText {
				name += " " + string(p.next().raw)
			}
			skipped = append(skipped, SkippedRule{Name: name, Reason: "include は扱いません"})
			continue
		case t.is(tIdent, "rule"), t.is(tIdent, "private"), t.is(tIdent, "global"):
			r, name, err := p.parseRule()
			if name != "" {
				prev = name
			}
			if err == errIdenticalRedefinition {
				// 同じ本文の再定義。先の定義（読み込んだか、数えたか）がそのまま効く。
				continue
			}
			if err != nil {
				if name == "" {
					name = "（名前不明）"
				}
				if name != "（名前不明）" && p.lastFP != "" {
					if _, seen := p.skippedFP[name]; !seen {
						p.skippedFP[name] = p.lastFP
					}
				}
				skipped = append(skipped, SkippedRule{Name: name, Reason: err.Error()})
				continue
			}
			p.known[r.name] = true
			p.loadedFP[r.name] = r.fp
			rules = append(rules, r)
		default:
			// ルールの外にある読めないもの。次の rule まで飛ばして 1 件として数える。
			reason := fmt.Sprintf("読めない字句 %s", t)
			if prev != "" {
				reason += fmt.Sprintf("（直前のルール %s の後ろ）", prev)
			}
			skipped = append(skipped, SkippedRule{Name: "（ルールの外）", Reason: reason})
			for !p.peek().atEnd() {
				q := p.peek()
				if q.is(tIdent, "rule") || q.is(tIdent, "private") || q.is(tIdent, "global") || q.is(tIdent, "import") {
					break
				}
				p.next()
			}
		}
	}
	return rules, skipped
}

// parseRule reads one rule. On error it has already advanced past the rule's
// closing brace (when one can be found), so the caller can go on.
func (p *ruleParser) parseRule() (r *yaraRule, name string, err error) {
	r = &yaraRule{meta: map[string]string{}}
	var unsupported error
	ruleStart := p.pos
	p.lastFP = ""
	for {
		t := p.peek()
		if t.is(tIdent, "private") {
			r.private = true
			p.next()
			continue
		}
		if t.is(tIdent, "global") {
			// global は他の全ルールの成否を変える。扱わない。
			unsupported = fmt.Errorf("global rule は扱いません")
			p.next()
			continue
		}
		break
	}
	if !p.peek().is(tIdent, "rule") {
		p.skipRuleBody()
		return nil, "", fmt.Errorf("rule がありません: %s", p.peek())
	}
	p.next()
	nt := p.next()
	if nt.kind != tIdent {
		p.skipRuleBody()
		return nil, "", fmt.Errorf("ルール名がありません: %s", nt)
	}
	name = nt.text
	r.name = name
	if p.peek().is(tPunct, ":") {
		p.next()
		for p.peek().kind == tIdent {
			r.tags = append(r.tags, p.next().text)
		}
	}
	if !p.peek().is(tPunct, "{") {
		p.skipRuleBody()
		return nil, name, fmt.Errorf("ルール本体の { がありません: %s", p.peek())
	}
	p.next()

	// 本体の字句を閉じ括弧まで集める。hex 文字列は 1 字句なので { } を数えるだけでよい。
	start := p.pos
	depth := 1
	for depth > 0 {
		t := p.next()
		switch {
		case t.atEnd():
			return nil, name, fmt.Errorf("ルール本体の } がありません")
		case t.is(tPunct, "{"):
			depth++
		case t.is(tPunct, "}"):
			depth--
		}
	}
	body := append([]token(nil), p.toks[start:p.pos-1]...)
	body = append(body, token{kind: tEOF})

	// 同じ名前の再定義。本文（修飾・印を含む字句の並び）が同じなら無かったことに
	// する。サーバは private rule を参照する側の各ルールに同梱する（PR #2284）ので、
	// 一式の中に同じ定義が何度も現れる。本文が違えば、これまでどおり数える。
	fp := tokenFingerprint(p.toks[ruleStart:p.pos])
	r.fp = fp
	p.lastFP = fp
	if prev, ok := p.loadedFP[name]; ok {
		if prev == fp {
			return nil, name, errIdenticalRedefinition
		}
		return nil, name, fmt.Errorf("同じ名前のルールが既にあります")
	}
	if prev, ok := p.skippedFP[name]; ok && prev == fp {
		return nil, name, errIdenticalRedefinition
	}
	if unsupported != nil {
		return nil, name, unsupported
	}
	bp := &ruleParser{toks: body, known: p.known}
	if err := bp.parseBody(r); err != nil {
		return nil, name, err
	}
	return r, name, nil
}

// errIdenticalRedefinition は、同じ名前・同じ本文の再定義（読み込まず、数えもしない）。
var errIdenticalRedefinition = errors.New("同じ本文の再定義")

// tokenFingerprint は字句の並びを 1 本の文字列にする（空白・改行・注記の違いは
// 字句に現れないので同じになる）。
func tokenFingerprint(toks []token) string {
	var sb strings.Builder
	for _, t := range toks {
		fmt.Fprintf(&sb, "%d\x00%s\x00%d\x00%x\x00%s\x01", t.kind, t.text, t.num, t.raw, t.re)
	}
	return sb.String()
}

// skipRuleBody advances past the next {…} block, if any, so parsing can
// resume at the following rule.
func (p *ruleParser) skipRuleBody() {
	for !p.peek().atEnd() && !p.peek().is(tPunct, "{") {
		if p.peek().is(tIdent, "rule") && p.pos > 0 {
			return
		}
		p.next()
	}
	if p.peek().atEnd() {
		return
	}
	p.next()
	depth := 1
	for depth > 0 && !p.peek().atEnd() {
		t := p.next()
		if t.is(tPunct, "{") {
			depth++
		} else if t.is(tPunct, "}") {
			depth--
		}
	}
}

func (p *ruleParser) sectionStart() string {
	t := p.peek()
	if t.kind == tIdent && p.peekAt(1).is(tPunct, ":") {
		switch t.text {
		case "meta", "strings", "condition":
			return t.text
		}
	}
	return ""
}

func (p *ruleParser) parseBody(r *yaraRule) error {
	for _, t := range p.toks {
		if t.kind == tErr {
			return fmt.Errorf("字句の誤り: %s", t.text)
		}
	}
	sawCondition := false
	for p.peek().kind != tEOF {
		sec := p.sectionStart()
		if sec == "" {
			return fmt.Errorf("meta / strings / condition のどれでもない: %s", p.peek())
		}
		p.next()
		p.next()
		switch sec {
		case "meta":
			if err := p.parseMeta(r); err != nil {
				return err
			}
		case "strings":
			if err := p.parseStrings(r); err != nil {
				return err
			}
		case "condition":
			cond, err := p.parseCondition(r)
			if err != nil {
				return fmt.Errorf("条件を読めません: %w", err)
			}
			r.cond = cond
			sawCondition = true
		}
	}
	if !sawCondition {
		return fmt.Errorf("condition がありません")
	}
	return nil
}

func (p *ruleParser) parseMeta(r *yaraRule) error {
	for p.peek().kind != tEOF && p.sectionStart() == "" {
		k := p.next()
		if k.kind != tIdent || !p.peek().is(tPunct, "=") {
			return fmt.Errorf("meta を読めません: %s", k)
		}
		p.next()
		v := p.next()
		switch {
		case v.kind == tText:
			r.meta[k.text] = string(v.raw)
		case v.kind == tNumber:
			r.meta[k.text] = strconv.FormatInt(v.num, 10)
		case v.is(tPunct, "-") && p.peek().kind == tNumber:
			r.meta[k.text] = "-" + strconv.FormatInt(p.next().num, 10)
		case v.is(tIdent, "true"), v.is(tIdent, "false"):
			r.meta[k.text] = v.text
		default:
			return fmt.Errorf("meta %s の値を読めません: %s", k.text, v)
		}
	}
	return nil
}

func (p *ruleParser) parseStrings(r *yaraRule) error {
	anon := 0
	seen := map[string]bool{}
	for p.peek().kind != tEOF && p.sectionStart() == "" {
		id := p.next()
		if id.kind != tStringID || strings.HasSuffix(id.text, "*") {
			return fmt.Errorf("文字列の定義を読めません: %s", id)
		}
		if !p.peek().is(tPunct, "=") {
			return fmt.Errorf("文字列 %s に = がありません", id.text)
		}
		p.next()
		ys := &yaraString{id: id.text}
		if id.text == "$" {
			anon++
			ys.id = fmt.Sprintf("$%d", anon) // 名前では参照されない（them / $* だけ）
			ys.anonymous = true
		} else if seen[id.text] {
			return fmt.Errorf("文字列 %s が二重に定義されています", id.text)
		}
		seen[ys.id] = true

		v := p.next()
		switch v.kind {
		case tText:
			if len(v.raw) == 0 {
				return fmt.Errorf("文字列 %s が空です", id.text)
			}
			ys.strType = yaraText
			ys.text = v.raw
		case tHex:
			hp, err := parseHexPattern(v.text)
			if err != nil {
				return fmt.Errorf("文字列 %s（hex）: %w", id.text, err)
			}
			ys.strType = yaraHex
			ys.hex = hp
		case tRegex:
			ys.strType = yaraRegex
			ys.reSrc, ys.reFlags = v.text, v.re
		default:
			return fmt.Errorf("文字列 %s の値を読めません: %s", id.text, v)
		}
		if err := p.parseModifiers(ys); err != nil {
			return fmt.Errorf("文字列 %s: %w", id.text, err)
		}
		if ys.strType == yaraRegex {
			if err := compileYARARegex(ys); err != nil {
				return fmt.Errorf("文字列 %s（正規表現）: %w", id.text, err)
			}
		}
		r.strings = append(r.strings, ys)
	}
	return nil
}

func (p *ruleParser) parseModifiers(ys *yaraString) error {
	for p.peek().kind == tIdent && p.sectionStart() == "" {
		m := p.peek().text
		switch m {
		case "ascii":
			ys.ascii = true
		case "wide":
			ys.wide = true
		case "nocase":
			ys.nocase = true
		case "fullword":
			ys.fullword = true
		case "private":
			// 一致の報告に含めないだけ。評価には影響しない。
		case "xor", "base64", "base64wide":
			return fmt.Errorf("修飾 %s は扱いません", m)
		default:
			// 修飾ではない識別子（次の文字列定義ではありえないので、ここで誤り）
			return fmt.Errorf("知らない修飾 %s", m)
		}
		p.next()
	}
	if ys.strType == yaraHex && (ys.ascii || ys.wide || ys.nocase || ys.fullword) {
		return fmt.Errorf("hex 文字列に ascii / wide / nocase / fullword は付けられません")
	}
	if ys.strType == yaraRegex && ys.wide {
		return fmt.Errorf("wide の正規表現は扱いません")
	}
	return nil
}

// reHighByteEscape finds \xHH escapes for bytes ≥ 0x80. Go の regexp は UTF-8 の
// 文字として照合するので、生のバイト 0x80 以上には一致しない（黙って一致しない
// ルールになる）。読み込まずに数える。
var reHighByteEscape = regexp.MustCompile(`\\x[89a-fA-F][0-9a-fA-F]`)

func compileYARARegex(ys *yaraString) error {
	if reHighByteEscape.MatchString(ys.reSrc) {
		return fmt.Errorf("0x80 以上のバイトを指す \\x は扱いません")
	}
	flags := ""
	if strings.Contains(ys.reFlags, "i") || ys.nocase {
		flags += "i"
	}
	if strings.Contains(ys.reFlags, "s") {
		flags += "s"
	}
	src := ys.reSrc
	if flags != "" {
		src = "(?" + flags + ")" + src
	}
	re, err := regexp.Compile(src)
	if err != nil {
		return err
	}
	ys.regex = re
	return nil
}

// ─── 条件 ─────────────────────────────────────────────────────

// 結合の強さ（YARA と同じ順）。
var infixBP = map[string]int{
	"or": 1, "and": 2,
	"==": 4, "!=": 4, "<": 4, "<=": 4, ">": 4, ">=": 4,
	"|": 5, "^": 6, "&": 7, "<<": 8, ">>": 8,
	"+": 9, "-": 9, "*": 10, "\\": 10, "%": 10,
}

const bpNot = 3
const bpUnary = 11

func (p *ruleParser) parseCondition(r *yaraRule) (boolNode, error) {
	e, err := p.parseExpr(r, 0)
	if err != nil {
		return nil, err
	}
	if p.peek().kind != tEOF {
		return nil, fmt.Errorf("条件の後ろに読めないものがあります: %s", p.peek())
	}
	b, ok := asBool(e)
	if !ok {
		return nil, fmt.Errorf("条件が真偽値ではありません")
	}
	return b, nil
}

// asBool accepts a boolean, or an integer used as one (YARA: 0 以外は真)。
func asBool(e any) (boolNode, bool) {
	switch x := e.(type) {
	case boolNode:
		return x, true
	case intNode:
		return &nIntBool{x}, true
	}
	return nil, false
}

func (p *ruleParser) parseExpr(r *yaraRule, minBP int) (any, error) {
	left, err := p.parsePrefix(r)
	if err != nil {
		return nil, err
	}
	for {
		t := p.peek()
		var op string
		if t.kind == tIdent && (t.text == "and" || t.text == "or") {
			op = t.text
		} else if t.kind == tPunct {
			op = t.text
		} else {
			break
		}
		bp, ok := infixBP[op]
		if !ok || bp <= minBP {
			break
		}
		// "N% of" の % はここに来ない（parsePrefix が先に読む）。
		p.next()
		right, err := p.parseExpr(r, bp)
		if err != nil {
			return nil, err
		}
		left, err = combine(op, left, right)
		if err != nil {
			return nil, err
		}
	}
	return left, nil
}

func combine(op string, l, r any) (any, error) {
	switch op {
	case "and", "or":
		lb, ok1 := asBool(l)
		rb, ok2 := asBool(r)
		if !ok1 || !ok2 {
			return nil, fmt.Errorf("%s の両辺が真偽値ではありません", op)
		}
		if op == "and" {
			return &nAnd{lb, rb}, nil
		}
		return &nOr{lb, rb}, nil
	case "==", "!=", "<", "<=", ">", ">=":
		if ls, ok := l.(strNode); ok {
			rs, ok2 := r.(strNode)
			if !ok2 || (op != "==" && op != "!=") {
				return nil, fmt.Errorf("文字列の比較は == と != だけを扱います")
			}
			return &nStrCmp{op, ls, rs}, nil
		}
		li, ok1 := l.(intNode)
		ri, ok2 := r.(intNode)
		if !ok1 || !ok2 {
			return nil, fmt.Errorf("%s の両辺が整数ではありません", op)
		}
		return &nCmp{op, li, ri}, nil
	default:
		li, ok1 := l.(intNode)
		ri, ok2 := r.(intNode)
		if !ok1 || !ok2 {
			return nil, fmt.Errorf("%s の両辺が整数ではありません", op)
		}
		return &nArith{op, li, ri}, nil
	}
}

var readIntFuncs = map[string]struct {
	size   int
	signed bool
	big    bool
}{
	"uint8": {1, false, false}, "uint16": {2, false, false}, "uint32": {4, false, false},
	"int8": {1, true, false}, "int16": {2, true, false}, "int32": {4, true, false},
	"uint8be": {1, false, true}, "uint16be": {2, false, true}, "uint32be": {4, false, true},
	"int8be": {1, true, true}, "int16be": {2, true, true}, "int32be": {4, true, true},
}

func (p *ruleParser) parseInt(r *yaraRule, minBP int) (intNode, error) {
	e, err := p.parseExpr(r, minBP)
	if err != nil {
		return nil, err
	}
	i, ok := e.(intNode)
	if !ok {
		return nil, fmt.Errorf("整数が要る位置に真偽値があります")
	}
	return i, nil
}

func (p *ruleParser) expect(text string) error {
	t := p.next()
	if !t.is(tPunct, text) && !t.is(tIdent, text) {
		return fmt.Errorf("%s が要る位置に %s があります", text, t)
	}
	return nil
}

func (p *ruleParser) parsePrefix(r *yaraRule) (any, error) {
	t := p.next()
	switch t.kind {
	case tNumber:
		// "N of …" / "N% of …"
		if p.peek().is(tIdent, "of") {
			return p.parseOf(r, quantN, t.num)
		}
		if p.peek().is(tPunct, "%") && p.peekAt(1).is(tIdent, "of") {
			p.next()
			return p.parseOf(r, quantPercent, t.num)
		}
		return &nInt{t.num}, nil
	case tText:
		return &nStrLit{string(t.raw)}, nil
	case tStringID:
		ys, err := p.lookup(r, t.text)
		if err != nil {
			return nil, err
		}
		if p.peek().is(tIdent, "at") {
			p.next()
			at, err := p.parseInt(r, bpUnary-1)
			if err != nil {
				return nil, err
			}
			return &nStrAt{s: ys, at: at}, nil
		}
		if p.peek().is(tIdent, "in") {
			p.next()
			lo, hi, err := p.parseRange(r)
			if err != nil {
				return nil, err
			}
			return &nStrIn{s: ys, lo: lo, hi: hi}, nil
		}
		return &nStr{s: ys}, nil
	case tCount:
		ys, err := p.lookup(r, "$"+t.text[1:])
		if err != nil {
			return nil, err
		}
		if p.peek().is(tIdent, "in") {
			return nil, fmt.Errorf("%s in (…) は扱いません", t.text)
		}
		return &nCount{s: ys}, nil
	case tOffset:
		ys, err := p.lookup(r, "$"+t.text[1:])
		if err != nil {
			return nil, err
		}
		var idx intNode = &nInt{1}
		if p.peek().is(tPunct, "[") {
			p.next()
			if idx, err = p.parseInt(r, 0); err != nil {
				return nil, err
			}
			if err := p.expect("]"); err != nil {
				return nil, err
			}
		}
		return &nOffset{s: ys, idx: idx}, nil
	case tLength:
		return nil, fmt.Errorf("一致の長さ %s は扱いません", t.text)
	case tPunct:
		switch t.text {
		case "(":
			e, err := p.parseExpr(r, 0)
			if err != nil {
				return nil, err
			}
			if err := p.expect(")"); err != nil {
				return nil, err
			}
			return e, nil
		case "-", "~":
			x, err := p.parseInt(r, bpUnary)
			if err != nil {
				return nil, err
			}
			return &nUnary{t.text, x}, nil
		}
		return nil, fmt.Errorf("ここに来られない記号 %s", t.text)
	case tIdent:
		switch t.text {
		case "true":
			return &nConst{true}, nil
		case "false":
			return &nConst{false}, nil
		case "not":
			x, err := p.parseExpr(r, bpNot)
			if err != nil {
				return nil, err
			}
			b, ok := asBool(x)
			if !ok {
				return nil, fmt.Errorf("not の後ろが真偽値ではありません")
			}
			return &nNot{b}, nil
		case "filesize":
			return &nFilesize{}, nil
		case "any":
			return p.parseOf(r, quantAny, 0)
		case "all":
			return p.parseOf(r, quantAll, 0)
		case "none":
			return p.parseOf(r, quantNone, 0)
		case "for":
			return p.parseFor(r)
		case "pe":
			if p.peek().is(tPunct, ".") {
				return p.parsePE(r)
			}
		}
		if p.vars[t.text] {
			return &nVar{t.text}, nil
		}
		if f, ok := readIntFuncs[t.text]; ok {
			if err := p.expect("("); err != nil {
				return nil, err
			}
			off, err := p.parseInt(r, 0)
			if err != nil {
				return nil, err
			}
			if err := p.expect(")"); err != nil {
				return nil, err
			}
			return &nReadInt{off: off, size: f.size, signed: f.signed, big: f.big}, nil
		}
		if p.known[t.text] && !p.peek().is(tPunct, ".") {
			return &nRuleRef{name: t.text}, nil
		}
		if p.peek().is(tPunct, ".") {
			return nil, fmt.Errorf("モジュール %s.%s は扱いません", t.text, p.peekAt(1))
		}
		return nil, fmt.Errorf("知らない識別子 %s（未定義のルールか、扱わない構文）", t.text)
	case tEOF:
		return nil, fmt.Errorf("条件が途中で終わっています")
	}
	return nil, fmt.Errorf("読めない字句 %s", t)
}

func (p *ruleParser) parseRange(r *yaraRule) (intNode, intNode, error) {
	if err := p.expect("("); err != nil {
		return nil, nil, err
	}
	lo, err := p.parseInt(r, 0)
	if err != nil {
		return nil, nil, err
	}
	if err := p.expect(".."); err != nil {
		return nil, nil, err
	}
	hi, err := p.parseInt(r, 0)
	if err != nil {
		return nil, nil, err
	}
	if err := p.expect(")"); err != nil {
		return nil, nil, err
	}
	return lo, hi, nil
}

func (p *ruleParser) parseOf(r *yaraRule, q quantKind, n int64) (any, error) {
	if err := p.expect("of"); err != nil {
		return nil, err
	}
	set, err := p.parseStringSet(r)
	if err != nil {
		return nil, err
	}
	if p.peek().is(tIdent, "in") || p.peek().is(tIdent, "at") {
		return nil, fmt.Errorf("「… of … %s」は扱いません", p.peek().text)
	}
	if err := checkQuant(q, n, len(set)); err != nil {
		return nil, err
	}
	return &nOf{q: q, n: n, set: set}, nil
}

func checkQuant(q quantKind, n int64, size int) error {
	switch q {
	case quantN:
		if n < 1 || n > int64(size) {
			return fmt.Errorf("%d of の数が対象の %d 本と合いません", n, size)
		}
	case quantPercent:
		if n < 1 || n > 100 {
			return fmt.Errorf("%d%% of の割合を読めません", n)
		}
	}
	return nil
}

func (p *ruleParser) parseStringSet(r *yaraRule) ([]*yaraString, error) {
	var set []*yaraString
	switch t := p.next(); {
	case t.is(tIdent, "them"):
		set = append(set, r.strings...)
	case t.is(tPunct, "("):
		for {
			e := p.next()
			if e.kind != tStringID {
				return nil, fmt.Errorf("of ( … ) に文字列以外 %s があります（ルールの集合は扱いません）", e)
			}
			got, err := r.expandStringSet(e.text)
			if err != nil {
				return nil, err
			}
			set = append(set, got...)
			if p.peek().is(tPunct, ",") {
				p.next()
				continue
			}
			if err := p.expect(")"); err != nil {
				return nil, err
			}
			break
		}
	default:
		return nil, fmt.Errorf("of の後ろを読めません: %s", t)
	}
	if len(set) == 0 {
		// 「0 本中 0 本」は常に真になる。読み込まない。
		return nil, fmt.Errorf("of の対象の文字列が 1 本もありません")
	}
	return set, nil
}

// lookup resolves a string reference; inside for … of, a bare "$" is the
// current string.
func (p *ruleParser) lookup(r *yaraRule, id string) (*yaraString, error) {
	if id == "$" && p.inForOf > 0 {
		return curString, nil
	}
	return r.lookupString(id)
}

// parseQuant reads any / all / none / N / N% (before "of" or a variable).
func (p *ruleParser) parseQuant() (quantKind, int64, error) {
	t := p.next()
	switch {
	case t.is(tIdent, "any"):
		return quantAny, 0, nil
	case t.is(tIdent, "all"):
		return quantAll, 0, nil
	case t.is(tIdent, "none"):
		return quantNone, 0, nil
	case t.kind == tNumber:
		if p.peek().is(tPunct, "%") {
			p.next()
			return quantPercent, t.num, nil
		}
		return quantN, t.num, nil
	}
	return 0, 0, fmt.Errorf("for の量化子を読めません: %s", t)
}

// parseFor reads "for Q of SET : ( … )" and "for Q i in (a..b) : ( … )".
func (p *ruleParser) parseFor(r *yaraRule) (any, error) {
	q, n, err := p.parseQuant()
	if err != nil {
		return nil, err
	}
	if p.peek().is(tIdent, "of") {
		p.next()
		set, err := p.parseStringSet(r)
		if err != nil {
			return nil, err
		}
		if err := checkQuant(q, n, len(set)); err != nil {
			return nil, err
		}
		if err := p.expect(":"); err != nil {
			return nil, err
		}
		p.inForOf++
		body, err := p.parseForBody(r)
		p.inForOf--
		if err != nil {
			return nil, err
		}
		return &nForOf{q: q, n: n, set: set, body: body}, nil
	}
	v := p.next()
	if v.kind != tIdent || !p.peek().is(tIdent, "in") {
		return nil, fmt.Errorf("for の形を読めません（for … of か for … <変数> in だけを扱います）")
	}
	if p.vars[v.text] || p.known[v.text] {
		return nil, fmt.Errorf("for の変数 %s が他の名前と重なります", v.text)
	}
	p.next()
	if !p.peek().is(tPunct, "(") {
		return nil, fmt.Errorf("for … in の後ろは (a..b) だけを扱います")
	}
	lo, hi, err := p.parseRange(r)
	if err != nil {
		return nil, err
	}
	if q == quantPercent || (q == quantN && n < 1) {
		return nil, fmt.Errorf("for … in の量化子 %d%% は扱いません", n)
	}
	if err := p.expect(":"); err != nil {
		return nil, err
	}
	if p.vars == nil {
		p.vars = map[string]bool{}
	}
	p.vars[v.text] = true
	body, err := p.parseForBody(r)
	delete(p.vars, v.text)
	if err != nil {
		return nil, err
	}
	return &nForIn{q: q, n: n, name: v.text, lo: lo, hi: hi, body: body}, nil
}

func (p *ruleParser) parseForBody(r *yaraRule) (boolNode, error) {
	if !p.peek().is(tPunct, "(") {
		return nil, fmt.Errorf("for の本体は ( … ) で囲んでください")
	}
	e, err := p.parsePrefix(r)
	if err != nil {
		return nil, err
	}
	b, ok := asBool(e)
	if !ok {
		return nil, fmt.Errorf("for の本体が真偽値ではありません")
	}
	return b, nil
}

// parsePE reads "pe.<member>" (the "pe" token is already consumed).
func (p *ruleParser) parsePE(r *yaraRule) (any, error) {
	p.next() // "."
	m := p.next()
	if m.kind != tIdent {
		return nil, fmt.Errorf("pe. の後ろを読めません: %s", m)
	}
	name := m.text
	if v, ok := peConstants[name]; ok {
		return &nInt{v}, nil
	}
	switch name {
	case "linker_version":
		if !p.peek().is(tPunct, ".") {
			return nil, fmt.Errorf("pe.linker_version の後ろに .major / .minor が要ります")
		}
		p.next()
		sub := p.next()
		name += "." + sub.text
	case "sections":
		if err := p.expect("["); err != nil {
			return nil, err
		}
		idx, err := p.parseInt(r, 0)
		if err != nil {
			return nil, err
		}
		if err := p.expect("]"); err != nil {
			return nil, err
		}
		if err := p.expect("."); err != nil {
			return nil, err
		}
		f := p.next()
		sec := &nPESectionInt{idx: idx, field: f.text}
		if f.text == "name" {
			return &nPESectionName{sec}, nil
		}
		if !peSectionIntFields[f.text] {
			return nil, fmt.Errorf("モジュール pe.sections[].%s は扱いません", f.text)
		}
		return sec, nil
	case "imports", "exports":
		if err := p.expect("("); err != nil {
			return nil, err
		}
		var args []string
		for !p.peek().is(tPunct, ")") {
			a := p.next()
			if a.kind != tText {
				return nil, fmt.Errorf("モジュール pe.%s の引数は文字列だけを扱います（序数・正規表現は扱いません）", name)
			}
			args = append(args, string(a.raw))
			if p.peek().is(tPunct, ",") {
				p.next()
			}
		}
		p.next()
		switch {
		case name == "exports" && len(args) == 1:
			return &nPEExports{args[0]}, nil
		case name == "imports" && len(args) == 2:
			return &nPEImports{dll: args[0], fn: args[1]}, nil
		case name == "imports" && len(args) == 1:
			return &nPEImportCount{dll: args[0]}, nil
		}
		return nil, fmt.Errorf("モジュール pe.%s の引数 %d 個は扱いません", name, len(args))
	case "is_dll", "is_32bit", "is_64bit":
		if err := p.expect("("); err != nil {
			return nil, err
		}
		if err := p.expect(")"); err != nil {
			return nil, err
		}
		return &nPEPredicate{name}, nil
	}
	if peIntFields[name] {
		return &nPEInt{name}, nil
	}
	return nil, fmt.Errorf("モジュール pe.%s は扱いません", name)
}

func (r *yaraRule) lookupString(id string) (*yaraString, error) {
	if strings.HasSuffix(id, "*") || id == "$" {
		return nil, fmt.Errorf("%s は of の中でしか使えません（for は扱いません）", id)
	}
	for _, s := range r.strings {
		if s.id == id && !s.anonymous {
			return s, nil
		}
	}
	return nil, fmt.Errorf("定義されていない文字列 %s", id)
}

func (r *yaraRule) expandStringSet(pat string) ([]*yaraString, error) {
	if !strings.HasSuffix(pat, "*") {
		s, err := r.lookupString(pat)
		if err != nil {
			return nil, err
		}
		return []*yaraString{s}, nil
	}
	prefix := strings.TrimSuffix(pat, "*")
	var out []*yaraString
	for _, s := range r.strings {
		if prefix == "$" || (!s.anonymous && strings.HasPrefix(s.id, prefix)) {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s に当たる文字列がありません", pat)
	}
	return out, nil
}
