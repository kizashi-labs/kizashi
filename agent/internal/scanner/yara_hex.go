package scanner

import (
	"bytes"
	"fmt"
	"math/bits"
	"strconv"
	"strings"
)

// yara_hex.go は hex 文字列 { … } を読み、照合する。
//
// 以前は ?? を 00 に置き換えて完全一致で探し（ワイルドカードが一致しない）、
// 交替 ( A | B ) を読めずに**文字列ごと黙って捨てていた**。捨てられた文字列は
// 「all of them」から消えるので、文字列がそれ 1 本のルール
// （remsec_executable_blob_parser）は「0 本中 0 本」で全ファイルに一致した。
//
// いまは バイト（半バイトのワイルドカード X? / ?X / ?? を含む）・ジャンプ
// [n] [n-m] [n-] [-]・交替 ( … | … ) を扱う。~（否定）は扱わない（読み込まない）。

type hexElemKind int

const (
	hexByte hexElemKind = iota
	hexJump
	hexAlt
)

type hexElem struct {
	kind      hexElemKind
	val, mask byte        // hexByte: data&mask == val
	min, max  int         // hexJump: max < 0 は上限なし
	alts      [][]hexElem // hexAlt
}

type hexPattern struct {
	elems []hexElem
	// 先頭の固定バイト列（あれば bytes.Index で候補を絞る）
	prefix []byte
	// 先頭に来うるバイト（prefix が無いときの絞り込み）。全部 true なら絞れない。
	first [256]bool
}

func parseHexPattern(src string) (*hexPattern, error) {
	// hex の中のコメントを落とす
	for {
		i := strings.Index(src, "/*")
		if i < 0 {
			break
		}
		j := strings.Index(src[i+2:], "*/")
		if j < 0 {
			return nil, fmt.Errorf("閉じていない /* コメント")
		}
		src = src[:i] + " " + src[i+2+j+2:]
	}
	var lines []string
	for _, l := range strings.Split(src, "\n") {
		if k := strings.Index(l, "//"); k >= 0 {
			l = l[:k]
		}
		lines = append(lines, l)
	}
	src = strings.Join(lines, " ")

	hp := &hexParser{src: src}
	elems, err := hp.parseSeq(0)
	if err != nil {
		return nil, err
	}
	hp.skipSpace()
	if hp.i < len(hp.src) {
		return nil, fmt.Errorf("読めない文字 %q", hp.src[hp.i])
	}
	if len(elems) == 0 {
		return nil, fmt.Errorf("空です")
	}
	if elems[0].kind == hexJump || elems[len(elems)-1].kind == hexJump {
		return nil, fmt.Errorf("先頭・末尾にジャンプは置けません")
	}
	if !hexHasFixedByte(elems) {
		// 全部ワイルドカードの hex は何にでも一致する。読み込まない。
		return nil, fmt.Errorf("固定のバイトが 1 つもありません")
	}
	p := &hexPattern{elems: elems}
	for _, e := range elems {
		if e.kind != hexByte || e.mask != 0xFF {
			break
		}
		p.prefix = append(p.prefix, e.val)
	}
	hexFirstBytes(elems, &p.first)
	return p, nil
}

func hexHasFixedByte(el []hexElem) bool {
	for _, e := range el {
		switch e.kind {
		case hexByte:
			if e.mask != 0 {
				return true
			}
		case hexAlt:
			all := true
			for _, a := range e.alts {
				if !hexHasFixedByte(a) {
					all = false
				}
			}
			if all {
				return true
			}
		}
	}
	return false
}

// hexFirstBytes marks every byte value that can start a match.
func hexFirstBytes(el []hexElem, set *[256]bool) {
	if len(el) == 0 {
		for i := range set {
			set[i] = true
		}
		return
	}
	switch e := el[0]; e.kind {
	case hexByte:
		for v := 0; v < 256; v++ {
			if byte(v)&e.mask == e.val {
				set[v] = true
			}
		}
	case hexAlt:
		for _, a := range e.alts {
			hexFirstBytes(append(append([]hexElem(nil), a...), el[1:]...), set)
		}
	default:
		for i := range set {
			set[i] = true
		}
	}
}

type hexParser struct {
	src string
	i   int
}

func (h *hexParser) skipSpace() {
	for h.i < len(h.src) && strings.IndexByte(" \t\r\n", h.src[h.i]) >= 0 {
		h.i++
	}
}

func hexNibble(c byte) (val, mask byte, ok bool) {
	switch {
	case c == '?':
		return 0, 0, true
	case c >= '0' && c <= '9':
		return c - '0', 0xF, true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, 0xF, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, 0xF, true
	}
	return 0, 0, false
}

// parseSeq reads elements until ')' / '|' (inside an alternation) or the end.
func (h *hexParser) parseSeq(depth int) ([]hexElem, error) {
	var out []hexElem
	for {
		h.skipSpace()
		if h.i >= len(h.src) {
			return out, nil
		}
		c := h.src[h.i]
		switch {
		case c == ')' || c == '|':
			if depth == 0 {
				return nil, fmt.Errorf("対応しない %q", c)
			}
			return out, nil
		case c == '(':
			h.i++
			var alts [][]hexElem
			for {
				seq, err := h.parseSeq(depth + 1)
				if err != nil {
					return nil, err
				}
				if len(seq) == 0 {
					return nil, fmt.Errorf("交替に空の枝があります")
				}
				alts = append(alts, seq)
				h.skipSpace()
				if h.i >= len(h.src) {
					return nil, fmt.Errorf("閉じていない (")
				}
				if h.src[h.i] == '|' {
					h.i++
					continue
				}
				h.i++ // ')'
				break
			}
			out = append(out, hexElem{kind: hexAlt, alts: alts})
		case c == '[':
			end := strings.IndexByte(h.src[h.i:], ']')
			if end < 0 {
				return nil, fmt.Errorf("閉じていない [")
			}
			body := strings.ReplaceAll(h.src[h.i+1:h.i+end], " ", "")
			h.i += end + 1
			j, err := parseHexJump(body)
			if err != nil {
				return nil, err
			}
			out = append(out, j)
		case c == '~':
			return nil, fmt.Errorf("~（否定）は扱いません")
		default:
			if h.i+1 >= len(h.src) {
				return nil, fmt.Errorf("半端な hex %q", h.src[h.i:])
			}
			hv, hm, ok1 := hexNibble(h.src[h.i])
			lv, lm, ok2 := hexNibble(h.src[h.i+1])
			if !ok1 || !ok2 {
				return nil, fmt.Errorf("読めない hex %q", h.src[h.i:h.i+2])
			}
			out = append(out, hexElem{kind: hexByte, val: hv<<4 | lv, mask: hm<<4 | lm})
			h.i += 2
		}
	}
}

func parseHexJump(body string) (hexElem, error) {
	atoi := func(s string) (int, error) {
		v, err := strconv.Atoi(s)
		if err != nil || v < 0 {
			return 0, fmt.Errorf("ジャンプ [%s] を読めません", body)
		}
		return v, nil
	}
	if body == "-" {
		return hexElem{kind: hexJump, min: 0, max: -1}, nil
	}
	lo, hi, isRange := strings.Cut(body, "-")
	mn, err := atoi(lo)
	if err != nil {
		return hexElem{}, err
	}
	if !isRange {
		return hexElem{kind: hexJump, min: mn, max: mn}, nil
	}
	if hi == "" {
		return hexElem{kind: hexJump, min: mn, max: -1}, nil
	}
	mx, err := atoi(hi)
	if err != nil {
		return hexElem{}, err
	}
	if mx < mn {
		return hexElem{}, fmt.Errorf("ジャンプ [%s] の上限が下限より小さい", body)
	}
	return hexElem{kind: hexJump, min: mn, max: mx}, nil
}

// hexMemo remembers, per jump element, the positions from which the rest of
// the pattern is already known not to match.
//
// ★覚えないと二乗になる。{ 41 [-] 42 } を「A」だけのファイルに当てると、
// 候補ごとに残り全部を試し直していた（PR #2265 のレビュー。4KB→8KB で
// 42ms→175ms、1MB で 2 分を超えた）。ジャンプの後ろの照合は、どの候補から
// 来ても同じ位置なら同じ結果になる（続きはパターンの形で決まり、最初の
// 一致で受け入れる）ので、失敗した位置は覚えておけば試し直さなくてよい。
type hexMemo struct {
	failed map[*hexElem]*jumpMemo
	steps  int // hexMatchAt を呼んだ回数（試験で一次であることを確かめる）
}

type jumpMemo struct {
	// この位置から先（ファイルの終わりまで）は全部試して失敗した
	failedFrom int
	// 個別に失敗した位置（上限つきのジャンプ用）
	failedAt []uint64
}

func (m *hexMemo) of(e *hexElem, n int) *jumpMemo {
	if m.failed == nil {
		m.failed = map[*hexElem]*jumpMemo{}
	}
	jm := m.failed[e]
	if jm == nil {
		jm = &jumpMemo{failedFrom: n + 1, failedAt: make([]uint64, n/64+1)}
		m.failed[e] = jm
	}
	return jm
}

// nextOpen returns the first position in [p, limit] not yet known to fail,
// or -1. 失敗済みの位置は 64 個単位で読み飛ばす（上限つきのジャンプで、
// 候補ごとに範囲を 1 つずつ見ると 範囲×候補 になる）。
func (j *jumpMemo) nextOpen(p, limit int) int {
	if limit >= j.failedFrom {
		limit = j.failedFrom - 1
	}
	for p <= limit {
		w := ^j.failedAt[p/64] >> (uint(p) % 64) // #nosec G115 -- p は 0 以上
		if w == 0 {
			p = (p/64 + 1) * 64
			continue
		}
		p += bits.TrailingZeros64(w)
		if p > limit {
			return -1
		}
		return p
	}
	return -1
}

func (j *jumpMemo) markFailed(p int) { j.failedAt[p/64] |= 1 << (uint(p) % 64) } // #nosec G115 -- p は 0 以上

// hexMatchAt reports whether el matches data starting at pos; k receives the
// end offset and decides whether to accept it (continuation for backtracking).
// k は常に「最初の一致を受け入れる」形でなければならない（memo の前提）。
func hexMatchAt(el []hexElem, data []byte, pos int, memo *hexMemo, k func(int) bool) bool {
	memo.steps++
	for len(el) > 0 && el[0].kind == hexByte {
		e := el[0]
		if pos >= len(data) || data[pos]&e.mask != e.val {
			return false
		}
		pos++
		el = el[1:]
	}
	if len(el) == 0 {
		return k(pos)
	}
	e, rest := &el[0], el[1:]
	switch e.kind {
	case hexJump:
		jm := memo.of(e, len(data))
		mx := len(data) - pos
		unbounded := e.max < 0 || e.max >= mx
		if !unbounded {
			mx = e.max
		}
		for p := jm.nextOpen(pos+e.min, pos+mx); p >= 0; p = jm.nextOpen(p+1, pos+mx) {
			if hexMatchAt(rest, data, p, memo, k) {
				return true
			}
			jm.markFailed(p)
		}
		if unbounded && pos+e.min < jm.failedFrom {
			jm.failedFrom = pos + e.min
		}
	case hexAlt:
		for _, a := range e.alts {
			if hexMatchAt(a, data, pos, memo, func(p int) bool { return hexMatchAt(rest, data, p, memo, k) }) {
				return true
			}
		}
	}
	return false
}

// findHexMatches returns the matches of p in data: the first
// maxMatchesPerString in offset order, and the exact total.
func findHexMatches(id string, p *hexPattern, data []byte) *strMatches {
	out, _ := findHexMatchesCounted(id, p, data)
	return out
}

func findHexMatchesCounted(id string, p *hexPattern, data []byte) (*strMatches, int) {
	out := &strMatches{exact: true}
	memo := &hexMemo{}
	try := func(pos int) {
		end := -1
		if hexMatchAt(p.elems, data, pos, memo, func(e int) bool { end = e; return true }) {
			out.total++
			if len(out.items) < maxMatchesPerString {
				out.items = append(out.items, YARAStringMatch{Identifier: id, Offset: int64(pos), Data: data[pos:end]})
			}
		}
	}
	if len(p.prefix) > 0 {
		off := 0
		for off < len(data) {
			idx := bytes.Index(data[off:], p.prefix)
			if idx < 0 {
				break
			}
			try(off + idx)
			off += idx + 1
		}
		return out, memo.steps
	}
	for pos := 0; pos < len(data); pos++ {
		if p.first[data[pos]] {
			try(pos)
		}
	}
	return out, memo.steps
}
