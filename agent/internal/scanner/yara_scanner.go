// Package scanner provides local on-device file scanning.
// yara_scanner.go implements a YARA-compatible rule evaluator using pure Go
// string matching and regexp. It handles a subset of YARA (see yara_parse.go);
// a rule using anything outside that subset is not loaded and is reported by
// Skipped(), so an unsupported construct never becomes "matches every file".
package scanner

import (
	"bytes"
	"io"
	"os"
	"regexp"
	"sync"
	"time"
)

// ─── Types ────────────────────────────────────────────────────

// YARAMatch represents a single rule match.
type YARAMatch struct {
	RuleName  string
	Namespace string
	Tags      []string
	Strings   []YARAStringMatch
	Meta      map[string]string
}

// YARAStringMatch is a specific string that matched within a file.
type YARAStringMatch struct {
	Identifier string
	Offset     int64
	Data       []byte
}

// yaraStringType represents the type of a YARA string pattern.
type yaraStringType int

const (
	yaraText  yaraStringType = iota // "plain text"
	yaraHex                         // { DE AD BE EF }
	yaraRegex                       // /pattern/
)

// maxMatchesPerString caps how many matches of one string are kept per scan.
// #a や @a[i] はこの範囲で数える（それより多い一致は数えない）。
const maxMatchesPerString = 100

// yaraString is a compiled YARA string definition.
type yaraString struct {
	id        string
	anonymous bool // "$ = …"。them / $* からだけ参照される
	strType   yaraStringType
	text      []byte         // for yaraText
	hex       *hexPattern    // for yaraHex
	regex     *regexp.Regexp // for yaraRegex
	reSrc     string
	reFlags   string
	ascii     bool // 明示の ascii。wide が無ければ ascii として扱う（YARA の既定）
	nocase    bool
	wide      bool
	fullword  bool
}

func (ys *yaraString) matchASCII() bool { return ys.ascii || !ys.wide }

// yaraRule is a compiled YARA rule.
type yaraRule struct {
	name      string
	namespace string
	tags      []string
	meta      map[string]string
	strings   []*yaraString
	cond      boolNode
	private   bool   // 他のルールから参照されるだけで、一致としては報告しない
	fp        string // 字句の指紋（同じ本文の再定義を見分ける）
}

// YARAScanner holds compiled YARA rules and scans files/data.
type YARAScanner struct {
	mu      sync.RWMutex
	rules   []*yaraRule
	skipped []SkippedRule
	filter  *prefilter // rules から作る。ルールが変わったら nil に戻し、次の走査で作り直す
}

// NewYARAScanner creates an empty scanner.
func NewYARAScanner() *YARAScanner {
	return &YARAScanner{}
}

// LoadRules parses and compiles YARA rule text, adding to the scanner.
//
// ★評価できないルールは読み込まず、Skipped() に名前と理由を残す（誤りは返さない）。
// 1 本読めないだけでバンドル全体を捨てないため。以前は読めない条件を
// 「一致」に倒していて、手動スキャンで全ファイルに 18 本が一致した（2026-12-06）。
func (s *YARAScanner) LoadRules(rulesText string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	known := make(map[string]string, len(s.rules))
	for _, r := range s.rules {
		known[r.name] = r.fp
	}
	rules, skipped := parseYARAText(rulesText, known)
	s.rules = append(s.rules, rules...)
	s.filter = nil
	s.skipped = append(s.skipped, skipped...)
	return nil
}

// ReplaceRules replaces all rules with the given text.
func (s *YARAScanner) ReplaceRules(rulesText string) error {
	rules, skipped := parseYARAText(rulesText, nil)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rules = rules
	s.filter = nil
	s.skipped = skipped
	return nil
}

// RuleCount returns the number of loaded rules (skipped rules are not counted).
func (s *YARAScanner) RuleCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.rules)
}

// Skipped returns the rules that were not loaded because the scanner cannot
// evaluate them faithfully, with the reason for each.
func (s *YARAScanner) Skipped() []SkippedRule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]SkippedRule(nil), s.skipped...)
}

// ScanFile scans a file and returns any matching rules.
func (s *YARAScanner) ScanFile(path string) ([]YARAMatch, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	// Read up to 64MB for scanning
	const maxScan = 64 * 1024 * 1024
	data, err := io.ReadAll(io.LimitReader(f, maxScan))
	if err != nil {
		return nil, err
	}
	size := int64(len(data))
	if st, err := f.Stat(); err == nil && st.Size() > size {
		size = st.Size() // filesize は読んだ分ではなくファイルの大きさ
	}
	return s.scan(data, size), nil
}

// ScanBytes scans a byte slice and returns matching rules.
func (s *YARAScanner) ScanBytes(data []byte) []YARAMatch {
	return s.scan(data, int64(len(data)))
}

func (s *YARAScanner) scan(data []byte, filesize int64) []YARAMatch {
	rules, filter := s.snapshot()
	sc := &scanData{data: data, filter: filter}
	results := make(map[string]bool, len(rules))
	var matches []YARAMatch
	for _, rule := range rules {
		m, ok := evaluateRule(rule, sc, filesize, results)
		results[rule.name] = ok
		if ok && !rule.private {
			matches = append(matches, *m)
		}
	}
	return matches
}

// snapshot returns the current rules and the prefilter built from them.
func (s *YARAScanner) snapshot() ([]*yaraRule, *prefilter) {
	s.mu.RLock()
	rules, filter := append([]*yaraRule(nil), s.rules...), s.filter
	s.mu.RUnlock()
	if filter != nil {
		return rules, filter
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.filter == nil {
		s.filter = newPrefilter(s.rules)
	}
	return append([]*yaraRule(nil), s.rules...), s.filter
}

// scanData は 1 回の走査で使い回すもの（nocase 用の小文字化を 1 度だけ作る）。
type scanData struct {
	data  []byte
	lower []byte
	pe    *peInfo // pe モジュールの値（使うルールが来たときに 1 度だけ読む）

	filter *prefilter // nil なら絞らない（全部を探す）
	hinted []bool     // filter.scan の結果（最初に要ったときに 1 度だけ作る）
}

// mayMatch reports whether ys can occur in the data (false means it cannot).
func (d *scanData) mayMatch(ys *yaraString) bool {
	if d.filter == nil {
		return true
	}
	if d.hinted == nil {
		d.hinted = d.filter.scan(d.folded())
	}
	return d.filter.mayMatch(ys, d.hinted)
}

func (d *scanData) folded() []byte {
	if d.lower == nil {
		d.lower = asciiLower(d.data)
	}
	return d.lower
}

// asciiLower lowercases A-Z only, so the result has the same length as b.
// bytes.ToLower は非 ASCII で長さが変わり、オフセットがずれて落ちた（過去の panic）。
// YARA の nocase も ASCII の大文字小文字だけを同一視する。
func asciiLower(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return out
}

// ─── Rule Evaluator ───────────────────────────────────────────

func evaluateRule(rule *yaraRule, sc *scanData, filesize int64, results map[string]bool) (*YARAMatch, bool) {
	ctx := &evalCtx{data: sc.data, filesize: filesize, matches: map[*yaraString]*strMatches{}, rules: results, sd: sc}
	if rule.cond == nil || rule.cond.evalB(ctx) != triTrue {
		return nil, false
	}
	m := &YARAMatch{
		RuleName:  rule.name,
		Namespace: rule.namespace,
		Tags:      rule.tags,
		Meta:      rule.meta,
	}
	for _, ys := range rule.strings {
		// 条件が見なかった文字列も、報告のためにここで探す
		m.Strings = append(m.Strings, ctx.sm(ys).list()...)
	}
	return m, true
}

// findStringMatches matches one string alone (used by tests).
func findStringMatches(ys *yaraString, data []byte) []YARAStringMatch {
	return findMatches(ys, &scanData{data: data}).list()
}

func isAlnum(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// fullwordOK reports whether data[start:end] is delimited by non-alphanumeric
// characters (for wide matches, by non-alphanumeric UTF-16LE characters).
func fullwordOK(data []byte, start, end int, isWide bool) bool {
	if isWide {
		if start >= 2 && isAlnum(data[start-2]) && data[start-1] == 0 {
			return false
		}
		if end+1 < len(data) && isAlnum(data[end]) && data[end+1] == 0 {
			return false
		}
		return true
	}
	if start > 0 && isAlnum(data[start-1]) {
		return false
	}
	if end < len(data) && isAlnum(data[end]) {
		return false
	}
	return true
}

func findMatches(ys *yaraString, sc *scanData) *strMatches {
	data := sc.data
	switch ys.strType {
	case yaraText:
		// ascii と wide は別々に探し、位置の順に混ぜてから残す件数で切る
		// （@a[i] は位置の順で引く）。個数は残さない分も数える。
		search := func(pattern []byte, isWide bool) *strMatches {
			out := &strMatches{exact: true}
			// An empty pattern makes bytes.Index always return 0 — nothing to match.
			if len(pattern) == 0 {
				return out
			}
			hay := data
			if ys.nocase {
				pattern = asciiLower(pattern)
				hay = sc.folded()
			}
			offset := 0
			for offset <= len(hay) {
				idx := bytes.Index(hay[offset:], pattern)
				if idx < 0 {
					break
				}
				abs := offset + idx
				end := abs + len(pattern)
				if !ys.fullword || fullwordOK(data, abs, end, isWide) {
					out.total++
					if len(out.items) < maxMatchesPerString {
						out.items = append(out.items, YARAStringMatch{
							Identifier: ys.id,
							Offset:     int64(abs),
							Data:       data[abs:end],
						})
					}
				}
				offset = abs + 1
			}
			return out
		}
		var a, w *strMatches
		if ys.matchASCII() {
			a = search(ys.text, false)
		}
		if ys.wide {
			w = search(toUTF16LE(ys.text), true)
		}
		return mergeMatches(a, w)

	case yaraHex:
		if ys.hex != nil {
			return findHexMatches(ys.id, ys.hex, data)
		}

	case yaraRegex:
		if ys.regex == nil {
			break
		}
		// 正規表現は全部を数えない（大きなファイルで位置の一覧が膨らむ）。
		// 上限に届いたら個数は「数え切れていない」とする。
		locs := ys.regex.FindAllIndex(data, maxMatchesPerString)
		out := &strMatches{exact: len(locs) < maxMatchesPerString}
		for _, loc := range locs {
			if loc[1] == loc[0] {
				continue // 空の一致は一致に数えない
			}
			if ys.fullword && !fullwordOK(data, loc[0], loc[1], false) {
				continue
			}
			out.total++
			out.items = append(out.items, YARAStringMatch{
				Identifier: ys.id,
				Offset:     int64(loc[0]),
				Data:       data[loc[0]:loc[1]],
			})
		}
		return out
	}
	return &strMatches{exact: true}
}

// mergeMatches merges two offset-ordered match sets, keeping the first
// maxMatchesPerString by file offset.
func mergeMatches(a, b *strMatches) *strMatches {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	out := &strMatches{total: a.total + b.total, exact: a.exact && b.exact}
	i, j := 0, 0
	for len(out.items) < maxMatchesPerString && (i < len(a.items) || j < len(b.items)) {
		if j >= len(b.items) || (i < len(a.items) && a.items[i].Offset <= b.items[j].Offset) {
			out.items = append(out.items, a.items[i])
			i++
		} else {
			out.items = append(out.items, b.items[j])
			j++
		}
	}
	return out
}

func findBytesAll(id string, data, pattern []byte) []YARAStringMatch {
	var results []YARAStringMatch
	// Empty pattern would make bytes.Index always return 0 and walk offset past
	// the end of data (slice bounds out of range) — nothing to match.
	if len(pattern) == 0 {
		return results
	}
	offset := 0
	for {
		idx := bytes.Index(data[offset:], pattern)
		if idx < 0 {
			break
		}
		abs := offset + idx
		results = append(results, YARAStringMatch{
			Identifier: id,
			Offset:     int64(abs),
			Data:       data[abs : abs+len(pattern)],
		})
		offset = abs + 1
		if len(results) >= maxMatchesPerString {
			break
		}
	}
	return results
}

// toUTF16LE widens each byte to two (byte, 0x00), as YARA's "wide" does.
// YARA は文字コードを解釈せず、1 バイトごとに 0 を挟むだけ。
func toUTF16LE(b []byte) []byte {
	buf := make([]byte, 0, len(b)*2)
	for _, c := range b {
		buf = append(buf, c, 0)
	}
	return buf
}

// ─── File Scanner Integration ─────────────────────────────────

// ScanResult is the result of scanning a file.
type ScanResult struct {
	Path     string
	Matches  []YARAMatch
	ScanTime time.Duration
	Error    error
}

// ScanFileAsync scans a file asynchronously and sends result to ch.
func (s *YARAScanner) ScanFileAsync(path string, ch chan<- ScanResult) {
	go func() {
		start := time.Now()
		matches, err := s.ScanFile(path)
		ch <- ScanResult{
			Path:     path,
			Matches:  matches,
			ScanTime: time.Since(start),
			Error:    err,
		}
	}()
}
