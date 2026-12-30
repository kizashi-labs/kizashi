package scanner

import (
	"fmt"
	"math/rand"
	"strings"
	"sync"
	"testing"
)

func loadOne(t *testing.T, src string) *YARAScanner {
	t.Helper()
	s := NewYARAScanner()
	if err := s.LoadRules(src); err != nil {
		t.Fatal(err)
	}
	if sk := s.Skipped(); len(sk) != 0 {
		t.Fatalf("読み込めないルールがあります: %v", sk)
	}
	return s
}

// 絞り込みは、一致する文字列を「居ない」と言ってはならない。
// 文字列の種類ごとに、一致するデータを当てて素通しになることを見る。
func TestPrefilterNeverDropsAMatch(t *testing.T) {
	for _, c := range []struct{ name, str, data string }{
		{"文字列", `"Hello World"`, "xxHello Worldxx"},
		{"ファイルの先頭", `"Hello"`, "Hello"},
		{"末尾の 4 バイト", `"tail"`, "xxxxxxtail"},
		{"4 バイト未満", `"abc"`, "..abc"},
		{"データも 4 バイト未満", `"ab"`, "ab"},
		{"1 バイト（手掛かり無し）", `"A"`, "..A"},
		{"nocase", `"HeLLo" nocase`, "..hEllO.."},
		{"wide", `"hello" wide`, "..h\x00e\x00l\x00l\x00o\x00.."},
		{"ascii wide の wide 側", `"hello" ascii wide`, "..h\x00e\x00l\x00l\x00o\x00"},
		{"同じ文字の並び", `"aaaaaaaa"`, "baaaaaaaaab"},
		{"0 の並び", `"\x00\x00\x00\x00\x01"`, "x\x00\x00\x00\x00\x00\x01"},
		{"hex", `{ DE AD ?? BE EF 41 [1-3] 5A }`, "\xde\xad\x00\xbe\xefA..Z"},
		{"hex の大文字のバイト", `{ 41 42 43 44 45 }`, "ABCDE"},
		{"hex の交替だけ", `{ ( 41 42 | 43 44 ) 45 }`, "CDE"},
		{"正規表現", `/foo[0-9]+bar/`, "..foo12bar"},
		{"正規表現の交替", `/(alpha|beta|gamma)x/`, "..gammax"},
		{"空の枝がある交替", `/zz(alpha|)q/`, "..zzq"},
		{"手掛かりの無い枝がある交替", `/(alpha|[0-9]{3})/`, "..123"},
		{"0 回でもよい繰り返し", `/ab(long){0,2}cd/`, "abcd"},
		{"1 回以上の繰り返し", `/(long)+[0-9]/`, "longlong1"},
		{"大小を問わない正規表現", `/hello/i`, "..HELLO"},
		{"(?i) の k はケルビン記号にも一致する", `/abkcd/i`, "ab\u212acd"},
		{"(?i) の s は長い s にも一致する", `/abscd/i`, "ab\u017fcd"},
		{"途中だけの (?i)", `/ab(?i:k)cd/`, "ab\u212acd"},
		{"ASCII 以外を含む正規表現", `/検知ab/`, "..検知ab"},
	} {
		s := loadOne(t, "rule r { strings: $a = "+c.str+" condition: $a }")
		ys := s.rules[0].strings[0]
		if !findMatches(ys, &scanData{data: []byte(c.data)}).found() {
			t.Errorf("%s: 試験の材料が一致していません（この行は何も確かめていない）", c.name)
			continue
		}
		if len(s.ScanBytes([]byte(c.data))) != 1 {
			t.Errorf("%s: 一致する文字列を絞り込みで落としました", c.name)
		}
	}
}

// 逆に、居ない文字列は落ちること（全部を素通しする壊れ方では速くならない）。
func TestPrefilterDropsAbsentStrings(t *testing.T) {
	s := loadOne(t, `rule r { strings:
		$a = "absent-one" $b = "absent-two" wide $c = { 01 02 03 04 05 } $d = /nothere[0-9]+/ $e = "zq"
		condition: any of them }`)
	rules, filter := s.snapshot()
	sc := &scanData{data: []byte(strings.Repeat("ordinary text ", 50)), filter: filter}
	for _, ys := range rules[0].strings {
		if sc.mayMatch(ys) {
			t.Errorf("%s: 居ない文字列を候補に残しました", ys.id)
		}
	}
}

// 「N of」は途中で止めるようになった。全部を数えたときと答えが同じこと。
func TestOfCountsLikeAFullCount(t *testing.T) {
	words := []string{"alpha1", "bravo2", "charlie3", "delta4", "echo5"}
	var defs strings.Builder
	for i, w := range words {
		if i%2 == 0 {
			fmt.Fprintf(&defs, "$s%d = \"%s\"\n", i, w)
		} else {
			fmt.Fprintf(&defs, "$s%d = /%s/\n", i, w)
		}
	}
	n := len(words)
	quants := map[string]func(hit int) bool{
		"any":  func(h int) bool { return h >= 1 },
		"all":  func(h int) bool { return h == n },
		"none": func(h int) bool { return h == 0 },
		"1":    func(h int) bool { return h >= 1 },
		"3":    func(h int) bool { return h >= 3 },
		"5":    func(h int) bool { return h >= 5 },
		"40%":  func(h int) bool { return h*100 >= 40*n },
		"41%":  func(h int) bool { return h*100 >= 41*n },
		"100%": func(h int) bool { return h == n },
	}
	for q, want := range quants {
		s := loadOne(t, "rule r { strings: "+defs.String()+" condition: "+q+" of them }")
		for mask := 0; mask < 1<<n; mask++ {
			var data strings.Builder
			hit := 0
			for i, w := range words {
				if mask&(1<<i) != 0 {
					data.WriteString(w + " ")
					hit++
				}
			}
			if got := len(s.ScanBytes([]byte(data.String()))) == 1; got != want(hit) {
				t.Errorf("%s of them: %d 本居るとき %v、%v のはず", q, hit, got, want(hit))
			}
		}
	}
}

// 残り全部が居ても届かないなら、重い正規表現は走らせない。
func TestOfSkipsRegexWhenOutOfReach(t *testing.T) {
	s := loadOne(t, `rule r { strings: $a = "absent-one" $b = "absent-two" $re = /cd|ls/ condition: 3 of them }`)
	rules, filter := s.snapshot()
	sc := &scanData{data: []byte("ls ; cd /tmp"), filter: filter}
	ctx := &evalCtx{data: sc.data, matches: map[*yaraString]*strMatches{}, sd: sc}
	if rules[0].cond.evalB(ctx) == triTrue {
		t.Fatal("一致しないはずのデータに一致しました")
	}
	if len(ctx.matches) != 0 {
		t.Errorf("届かない条件のために %d 本を探しました", len(ctx.matches))
	}
}

// 条件が途中で決まっても、報告には一致した文字列を全部載せる。
func TestMatchReportsStringsTheConditionDidNotNeed(t *testing.T) {
	s := loadOne(t, `rule r { strings: $a = "first" $b = "second" condition: any of them }`)
	ms := s.ScanBytes([]byte("second first"))
	if len(ms) != 1 || len(ms[0].Strings) != 2 {
		t.Fatalf("一致した文字列が 2 本載るはず: %+v", ms)
	}
}

// ルールを足した・替えた後の走査は、新しいルールの手掛かりを使う。
func TestPrefilterFollowsRuleChanges(t *testing.T) {
	s := loadOne(t, `rule one { strings: $a = "marker-one" condition: $a }`)
	data := []byte("marker-one marker-two")
	if n := len(s.ScanBytes(data)); n != 1 {
		t.Fatalf("1 本のはず: %d", n)
	}
	_ = s.LoadRules(`rule two { strings: $a = "marker-two" condition: $a }`)
	_, filter := s.snapshot()
	if len(filter.hints) != 2 {
		t.Errorf("LoadRules の後も古い手掛かりのままです: %d 本", len(filter.hints))
	}
	if n := len(s.ScanBytes(data)); n != 2 {
		t.Errorf("2 本のはず: %d", n)
	}
	_ = s.ReplaceRules(`rule two { strings: $a = "marker-two" condition: $a }`)
	if _, filter = s.snapshot(); len(filter.hints) != 1 {
		t.Errorf("ReplaceRules の後も古い手掛かりのままです: %d 本", len(filter.hints))
	}
}

// 走査とルールの入れ替えは同時に起きる（常時メモリ走査と配布）。-race で見る。
func TestPrefilterConcurrentScanAndReload(t *testing.T) {
	s := loadOne(t, `rule one { strings: $a = "marker-one" condition: $a }`)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(seed int64) {
			defer wg.Done()
			r := rand.New(rand.NewSource(seed)) // #nosec G404 -- 試験の順番を混ぜるだけ
			for j := 0; j < 50; j++ {
				if r.Intn(4) == 0 {
					_ = s.ReplaceRules(`rule one { strings: $a = "marker-one" condition: $a }`)
				}
				if len(s.ScanBytes([]byte("..marker-one.."))) != 1 {
					t.Error("入れ替えの最中に一致を落としました")
				}
			}
		}(int64(i))
	}
	wg.Wait()
}
