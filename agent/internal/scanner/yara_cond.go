package scanner

import "encoding/binary"

// yara_cond.go は条件の構文木と評価。
//
// 値が定まらない（uint32 がファイルの外を読む・@a[5] が無い・0 で割る）ときは
// YARA と同じく「未定」とし、未定は一致に数えない。and / or では偽として扱い、
// not 未定 は未定のまま（not で反転して真にしない）。

type tri int8

const (
	triFalse tri = iota
	triTrue
	triUndef
)

func triOf(b bool) tri {
	if b {
		return triTrue
	}
	return triFalse
}

type evalCtx struct {
	data     []byte
	filesize int64
	matches  map[*yaraString]*strMatches // 調べた分だけ（nil は「調べて無かった」）
	rules    map[string]bool
	sd       *scanData        // 走査ごとに使い回すもの（pe の解析結果）
	cur      *yaraString      // for … of の中の「$」
	vars     map[string]int64 // for … i in の変数
}

// curString は for … of の本体の中の「$」「#」「@」を表す印。
var curString = &yaraString{id: "$"}

func (c *evalCtx) sm(s *yaraString) *strMatches {
	if s == curString {
		s = c.cur
	}
	ms, done := c.matches[s]
	if !done {
		// 条件が必要としたときに初めて探す。無ければ nil を覚える。
		if c.sd.mayMatch(s) {
			if m := findMatches(s, c.sd); m.found() {
				ms = m
			}
		}
		c.matches[s] = ms
	}
	return ms
}

// atLeast reports whether at least need strings of set are present. 答えが
// 決まったところで止める（残りは探さない）。
func (c *evalCtx) atLeast(set []*yaraString, need int) bool {
	if need <= 0 {
		return true
	}
	// 1 回読んだだけで「居ない」と分かる分を先に引く。残り全部が居ても
	// 届かないなら、重い正規表現を 1 本も走らせずに済む。
	possible := 0
	for _, s := range set {
		if c.possible(s) {
			possible++
		}
	}
	hit := 0
	for _, heavy := range []bool{false, true} {
		for _, s := range set {
			if !c.possible(s) || (s.strType == yaraRegex) != heavy {
				continue
			}
			if possible < need {
				return false
			}
			// 探した後に possible が変わるので、ここで数を合わせる
			if c.sm(s).found() {
				if hit++; hit >= need {
					return true
				}
			} else {
				possible--
			}
		}
	}
	return false
}

// possible reports whether s may be present, without searching for it.
func (c *evalCtx) possible(s *yaraString) bool {
	if ms, done := c.matches[s]; done {
		return ms.found()
	}
	return c.sd.mayMatch(s)
}

type boolNode interface{ evalB(*evalCtx) tri }
type intNode interface{ evalI(*evalCtx) (int64, bool) }

type nConst struct{ v bool }

func (n *nConst) evalB(*evalCtx) tri { return triOf(n.v) }

type nAnd struct{ l, r boolNode }

func (n *nAnd) evalB(c *evalCtx) tri {
	if n.l.evalB(c) != triTrue {
		return triFalse
	}
	return triOf(n.r.evalB(c) == triTrue)
}

type nOr struct{ l, r boolNode }

func (n *nOr) evalB(c *evalCtx) tri {
	if n.l.evalB(c) == triTrue {
		return triTrue
	}
	return triOf(n.r.evalB(c) == triTrue)
}

type nNot struct{ x boolNode }

func (n *nNot) evalB(c *evalCtx) tri {
	switch n.x.evalB(c) {
	case triTrue:
		return triFalse
	case triFalse:
		return triTrue
	}
	return triUndef
}

type nCmp struct {
	op   string
	l, r intNode
}

func (n *nCmp) evalB(c *evalCtx) tri {
	a, ok1 := n.l.evalI(c)
	b, ok2 := n.r.evalI(c)
	if !ok1 || !ok2 {
		return triUndef
	}
	switch n.op {
	case "==":
		return triOf(a == b)
	case "!=":
		return triOf(a != b)
	case "<":
		return triOf(a < b)
	case "<=":
		return triOf(a <= b)
	case ">":
		return triOf(a > b)
	case ">=":
		return triOf(a >= b)
	}
	return triUndef
}

type nStr struct{ s *yaraString }

func (n *nStr) evalB(c *evalCtx) tri { return triOf(c.sm(n.s).found()) }

type nStrAt struct {
	s  *yaraString
	at intNode
}

func (n *nStrAt) evalB(c *evalCtx) tri {
	off, ok := n.at.evalI(c)
	if !ok {
		return triUndef
	}
	sm := c.sm(n.s)
	for _, m := range sm.list() {
		if m.Offset == off {
			return triTrue
		}
	}
	if sm.unknownBeyond(off) {
		return triUndef // 残していない一致の中にあるかもしれない
	}
	return triFalse
}

type nStrIn struct {
	s      *yaraString
	lo, hi intNode
}

func (n *nStrIn) evalB(c *evalCtx) tri {
	lo, ok1 := n.lo.evalI(c)
	hi, ok2 := n.hi.evalI(c)
	if !ok1 || !ok2 {
		return triUndef
	}
	sm := c.sm(n.s)
	for _, m := range sm.list() {
		if m.Offset >= lo && m.Offset <= hi {
			return triTrue
		}
	}
	if sm.unknownBeyond(hi) {
		return triUndef
	}
	return triFalse
}

type quantKind int

const (
	quantAny quantKind = iota
	quantAll
	quantNone
	quantN
	quantPercent
)

type nOf struct {
	q   quantKind
	n   int64
	set []*yaraString
}

func (n *nOf) evalB(c *evalCtx) tri {
	total := len(n.set)
	switch n.q {
	case quantAny:
		return triOf(c.atLeast(n.set, 1))
	case quantAll:
		return triOf(c.atLeast(n.set, total))
	case quantNone:
		return triOf(!c.atLeast(n.set, 1))
	case quantN:
		return triOf(n.n <= int64(total) && c.atLeast(n.set, int(n.n)))
	case quantPercent:
		// hit*100 >= n*total を満たす最小の hit
		need := (n.n*int64(total) + 99) / 100
		return triOf(need <= int64(total) && c.atLeast(n.set, int(need)))
	}
	return triUndef
}

type nRuleRef struct{ name string }

func (n *nRuleRef) evalB(c *evalCtx) tri { return triOf(c.rules[n.name]) }

// ─── 整数 ─────────────────────────────────────────────────────

type nInt struct{ v int64 }

func (n *nInt) evalI(*evalCtx) (int64, bool) { return n.v, true }

type nFilesize struct{}

func (n *nFilesize) evalI(c *evalCtx) (int64, bool) { return c.filesize, true }

type nCount struct{ s *yaraString }

func (n *nCount) evalI(c *evalCtx) (int64, bool) {
	sm := c.sm(n.s)
	if sm == nil {
		return 0, true
	}
	if !sm.exact {
		return 0, false // 数え切れていない（正規表現が上限に届いた）
	}
	return int64(sm.total), true
}

type nOffset struct {
	s   *yaraString
	idx intNode
}

func (n *nOffset) evalI(c *evalCtx) (int64, bool) {
	i, ok := n.idx.evalI(c)
	ms := c.sm(n.s).list()
	if !ok || i < 1 || i > int64(len(ms)) {
		return 0, false // 無い一致・残していない一致の位置は未定
	}
	return ms[i-1].Offset, true
}

type nReadInt struct {
	off    intNode
	size   int
	signed bool
	big    bool
}

func (n *nReadInt) evalI(c *evalCtx) (int64, bool) {
	off, ok := n.off.evalI(c)
	// 「off+幅」は int64 の上限付近で桁あふれするので、引き算で比べる。
	if !ok || off < 0 || off > int64(len(c.data))-int64(n.size) {
		return 0, false
	}
	b := c.data[off : off+int64(n.size)]
	var u uint32
	switch n.size {
	case 1:
		u = uint32(b[0])
	case 2:
		if n.big {
			u = uint32(binary.BigEndian.Uint16(b))
		} else {
			u = uint32(binary.LittleEndian.Uint16(b))
		}
	case 4:
		if n.big {
			u = binary.BigEndian.Uint32(b)
		} else {
			u = binary.LittleEndian.Uint32(b)
		}
	}
	if !n.signed {
		return int64(u), true
	}
	switch n.size {
	case 1:
		return int64(int8(u)), true // #nosec G115 -- 1 バイトを符号付きで読む（YARA の int8）
	case 2:
		return int64(int16(u)), true // #nosec G115 -- 同上（int16）
	}
	return int64(int32(u)), true // #nosec G115 -- 同上（int32）
}

type nUnary struct {
	op string
	x  intNode
}

func (n *nUnary) evalI(c *evalCtx) (int64, bool) {
	v, ok := n.x.evalI(c)
	if !ok {
		return 0, false
	}
	if n.op == "-" {
		return -v, true
	}
	return ^v, true
}

type nArith struct {
	op   string
	l, r intNode
}

func (n *nArith) evalI(c *evalCtx) (int64, bool) {
	a, ok1 := n.l.evalI(c)
	b, ok2 := n.r.evalI(c)
	if !ok1 || !ok2 {
		return 0, false
	}
	switch n.op {
	case "+":
		return a + b, true
	case "-":
		return a - b, true
	case "*":
		return a * b, true
	case "\\":
		if b == 0 {
			return 0, false
		}
		return a / b, true
	case "%":
		if b == 0 {
			return 0, false
		}
		return a % b, true
	case "&":
		return a & b, true
	case "|":
		return a | b, true
	case "^":
		return a ^ b, true
	case "<<":
		if b < 0 || b > 63 {
			return 0, false
		}
		return a << uint(b), true // #nosec G115 -- 0..63 を確かめた
	case ">>":
		if b < 0 || b > 63 {
			return 0, false
		}
		return a >> uint(b), true // #nosec G115 -- 0..63 を確かめた
	}
	return 0, false
}

// strMatches は 1 本の文字列の一致。items は位置の順で、報告用に
// maxMatchesPerString 件まで残す。total はそれを超えた分も含めた個数
// （exact が false なら数え切れていない）。#a や $a at を items の件数で
// 評価すると、101 件目以降が無いことになる（#a == 100 が 101 件で真になる）。
type strMatches struct {
	items []YARAStringMatch
	total int
	exact bool
}

func (m *strMatches) found() bool { return m != nil && m.total > 0 }

func (m *strMatches) list() []YARAStringMatch {
	if m == nil {
		return nil
	}
	return m.items
}

// unknownBeyond reports whether an occurrence at or before off may exist
// among the occurrences that were not kept.
func (m *strMatches) unknownBeyond(off int64) bool {
	if m == nil || len(m.items) == 0 {
		return false
	}
	if len(m.items) >= m.total && m.exact {
		return false
	}
	return off > m.items[len(m.items)-1].Offset
}

// ─── 文字列（条件の中の "…"）・変数・for ──────────────────────

type strNode interface{ evalS(*evalCtx) (string, bool) }

type nStrLit struct{ v string }

func (n *nStrLit) evalS(*evalCtx) (string, bool) { return n.v, true }

type nStrCmp struct {
	op   string
	l, r strNode
}

func (n *nStrCmp) evalB(c *evalCtx) tri {
	a, ok1 := n.l.evalS(c)
	b, ok2 := n.r.evalS(c)
	if !ok1 || !ok2 {
		return triUndef
	}
	if n.op == "==" {
		return triOf(a == b)
	}
	return triOf(a != b)
}

// nIntBool は整数を真偽値として使う（YARA は 0 以外を真とする。pe.imports(dll) など）。
type nIntBool struct{ x intNode }

func (n *nIntBool) evalB(c *evalCtx) tri {
	v, ok := n.x.evalI(c)
	if !ok {
		return triUndef
	}
	return triOf(v != 0)
}

type nVar struct{ name string }

func (n *nVar) evalI(c *evalCtx) (int64, bool) {
	v, ok := c.vars[n.name]
	return v, ok
}

// quantOK は for の量化子を、真になった数と全体の数で判定する。
func quantOK(q quantKind, n int64, hit, total int) bool {
	switch q {
	case quantAny:
		return hit >= 1
	case quantAll:
		return hit == total
	case quantNone:
		return hit == 0
	case quantN:
		return int64(hit) >= n
	case quantPercent:
		return int64(hit)*100 >= n*int64(total)
	}
	return false
}

type nForOf struct {
	q    quantKind
	n    int64
	set  []*yaraString
	body boolNode
}

func (f *nForOf) evalB(c *evalCtx) tri {
	saved := c.cur
	defer func() { c.cur = saved }()
	hit := 0
	for _, s := range f.set {
		c.cur = s
		if f.body.evalB(c) == triTrue {
			hit++
		}
	}
	return triOf(quantOK(f.q, f.n, hit, len(f.set)))
}

// maxForRange は for … i in (a..b) で回す回数の上限。超えたら未定（YARA も上限を持つ）。
const maxForRange = 1 << 20

type nForIn struct {
	q      quantKind
	n      int64
	name   string
	lo, hi intNode
	body   boolNode
}

func (f *nForIn) evalB(c *evalCtx) tri {
	lo, ok1 := f.lo.evalI(c)
	hi, ok2 := f.hi.evalI(c)
	if !ok1 || !ok2 {
		return triUndef
	}
	if hi < lo {
		return triOf(quantOK(f.q, f.n, 0, 0))
	}
	if hi-lo >= maxForRange {
		return triUndef
	}
	if c.vars == nil {
		c.vars = map[string]int64{}
	}
	saved, had := c.vars[f.name]
	defer func() {
		if had {
			c.vars[f.name] = saved
		} else {
			delete(c.vars, f.name)
		}
	}()
	total := int(hi - lo + 1)
	hit := 0
	for i := lo; i <= hi; i++ {
		c.vars[f.name] = i
		if f.body.evalB(c) == triTrue {
			hit++
		}
	}
	return triOf(quantOK(f.q, f.n, hit, total))
}
