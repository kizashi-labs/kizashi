package scanner

import (
	"bytes"
	"regexp/syntax"
)

// yara_prefilter.go は、ファイルを 1 回読むだけで「一致しえない文字列」を落とす。
//
// 以前は 1 ファイルごとに全ルールの全文字列（配布中の一式で約 6,900 本）を
// 1 本ずつ先頭から探していた。ENDPOINT-01 の手動スキャンは 60 分で 33,340 ファイル
// までしか進まず、CPU 1 コアを使い切っていた（2026-12-24）。
//
// ここは**落とすだけ**で、一致とは言わない。「居るかもしれない」と出た文字列だけを
// これまでどおり findMatches が探す。だから間違えてよい向きは一方だけで、
// 一致する文字列を「居ない」と言ってはならない（手掛かりが作れないものは素通しする）。
//
// 手掛かりは ASCII の大文字小文字を畳んで持つ。大小を区別する文字列には
// 余計に通すだけで、見落としにはならない。

const (
	// 4 バイトの並びを 1<<prefilterBits 個の升目に散らす
	prefilterBits = 20
	// 手掛かりとして使う最短の長さ。1 バイトはどのファイルにも居るので使わない
	minHintLen = 2
	// 正規表現の「どれか 1 つは必ず含まれる」集合の上限。多すぎると絞れない
	maxHintAlts = 64
)

type prefilter struct {
	pats   [][]byte // 小文字化した手掛かり
	anchor []int    // pats[i] のうち表に載せた 4 バイトの位置
	bits   [1 << prefilterBits / 64]uint64
	table  map[uint32][]int32
	short  []int32 // 4 バイト未満の手掛かり

	// 文字列ごとの手掛かり。どれか 1 つが居れば候補。載っていない文字列は常に候補
	hints map[*yaraString][]int32
}

func prefilterSlot(v uint32) uint32 { return v * 2654435761 >> (32 - prefilterBits) }

func newPrefilter(rules []*yaraRule) *prefilter {
	p := &prefilter{table: map[uint32][]int32{}, hints: map[*yaraString][]int32{}}
	ids := map[string]int32{}
	for _, r := range rules {
		for _, ys := range r.strings {
			hs := stringHints(ys)
			if len(hs) == 0 {
				continue
			}
			list := make([]int32, 0, len(hs))
			for _, h := range hs {
				list = append(list, p.add(ids, asciiLower(h)))
			}
			p.hints[ys] = list
		}
	}
	return p
}

func (p *prefilter) add(ids map[string]int32, pat []byte) int32 {
	if id, ok := ids[string(pat)]; ok {
		return id
	}
	id := int32(len(p.pats)) // #nosec G115 -- ルールの文字列の本数（数千）
	ids[string(pat)] = id
	p.pats = append(p.pats, pat)
	p.anchor = append(p.anchor, 0)
	if len(pat) < 4 {
		p.short = append(p.short, id)
		return id
	}
	// 0 や同じ文字の並びはどのファイルにも多い。種類の多い 4 バイトを選び、
	// 同じなら他の手掛かりと重ならない方にする。
	best, bestScore := 0, -1<<30
	for o := 0; o+4 <= len(pat); o++ {
		score := 0
		for i, c := range pat[o : o+4] {
			if c != 0 && bytes.IndexByte(pat[o:o+i], c) < 0 {
				score += 1000
			}
		}
		score -= min(len(p.table[le32(pat[o:])]), 999)
		if score > bestScore {
			best, bestScore = o, score
		}
	}
	p.anchor[id] = best
	v := le32(pat[best:])
	s := prefilterSlot(v)
	p.bits[s>>6] |= 1 << (s & 63)
	p.table[v] = append(p.table[v], id)
	return id
}

func le32(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}

// scan は小文字化したデータを 1 回読み、どの手掛かりが居たかを返す。
func (p *prefilter) scan(lower []byte) []bool {
	found := make([]bool, len(p.pats))
	for _, id := range p.short {
		found[id] = bytes.Contains(lower, p.pats[id])
	}
	if len(lower) < 4 {
		return found
	}
	v := le32(lower) << 8
	for end := 3; end < len(lower); end++ {
		v = v>>8 | uint32(lower[end])<<24
		s := prefilterSlot(v)
		if p.bits[s>>6]&(1<<(s&63)) == 0 {
			continue
		}
		for _, id := range p.table[v] {
			if found[id] {
				continue
			}
			start := end - 3 - p.anchor[id]
			if start >= 0 && bytes.HasPrefix(lower[start:], p.pats[id]) {
				found[id] = true
			}
		}
	}
	return found
}

// mayMatch reports whether ys can match data for which scan returned found.
func (p *prefilter) mayMatch(ys *yaraString, found []bool) bool {
	hs, ok := p.hints[ys]
	if !ok {
		return true
	}
	for _, h := range hs {
		if found[h] {
			return true
		}
	}
	return false
}

// stringHints returns byte strings of which at least one occurs (ignoring
// ASCII case) in every match of ys, or nil if no usable set exists.
func stringHints(ys *yaraString) [][]byte {
	var out [][]byte
	switch ys.strType {
	case yaraText:
		if ys.matchASCII() {
			out = append(out, ys.text)
		}
		if ys.wide {
			out = append(out, toUTF16LE(ys.text))
		}
	case yaraHex:
		if ys.hex != nil {
			out = append(out, longestHexRun(ys.hex.elems))
		}
	case yaraRegex:
		// 読めなければ手掛かり無し＝素通し（読み込みのときに一度通っているので起きない）
		if ys.regex != nil {
			if re, err := syntax.Parse(ys.regex.String(), syntax.Perl); err == nil {
				for _, s := range regexHints(re) {
					out = append(out, []byte(s))
				}
			}
		}
	}
	for _, h := range out {
		if len(h) < minHintLen {
			return nil
		}
	}
	return out
}

// longestHexRun returns the longest run of fixed bytes that every match contains.
// 交替の枝の中は「必ず含まれる」とは言えないので見ない。
func longestHexRun(el []hexElem) []byte {
	var best, cur []byte
	for _, e := range el {
		if e.kind != hexByte || e.mask != 0xFF {
			cur = nil
			continue
		}
		cur = append(cur, e.val)
		if len(cur) > len(best) {
			best = append([]byte(nil), cur...)
		}
	}
	return best
}

// regexHints returns ASCII strings of which at least one occurs in every match
// of re, or nil. 候補のうち、いちばん短い要素がいちばん長い集合を選ぶ。
func regexHints(re *syntax.Regexp) []string {
	var best []string
	consider := func(v []string) {
		if hintScore(v) > hintScore(best) {
			best = v
		}
	}
	switch re.Op {
	case syntax.OpLiteral:
		consider([]string{longestASCII(re)})
	case syntax.OpConcat:
		for _, s := range re.Sub {
			consider(regexHints(s))
		}
	case syntax.OpAlternate:
		var all []string
		for _, s := range re.Sub {
			v := regexHints(s)
			if hintScore(v) == 0 {
				return nil // 手掛かりの無い枝が 1 つでもあれば、必ず含まれるとは言えない
			}
			all = append(all, v...)
		}
		consider(all)
	case syntax.OpCapture, syntax.OpPlus:
		return regexHints(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min > 0 {
			return regexHints(re.Sub[0])
		}
	}
	return best
}

func hintScore(v []string) int {
	if len(v) == 0 || len(v) > maxHintAlts {
		return 0
	}
	shortest := len(v[0])
	for _, s := range v {
		shortest = min(shortest, len(s))
	}
	if shortest < minHintLen {
		return 0
	}
	return shortest
}

// longestASCII returns the longest run of the literal that can only match the
// same ASCII bytes (up to ASCII case).
//
// ★(?i) の k と s は使わない。Go の regexp は Unicode で畳むので、k は U+212A
// （ケルビン記号）、s は U+017F（長い s）にも一致し、そのバイト列に k・s は居ない。
func longestASCII(re *syntax.Regexp) string {
	fold := re.Flags&syntax.FoldCase != 0
	best, start := "", 0
	flush := func(end int) {
		if end-start > len(best) {
			best = string(re.Rune[start:end])
		}
	}
	for i, r := range re.Rune {
		if r >= 0x80 || fold && (r|0x20 == 'k' || r|0x20 == 's') {
			flush(i)
			start = i + 1
		}
	}
	flush(len(re.Rune))
	return best
}
