package rules

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"

	sigma "github.com/bradleyjkemp/sigma-go"
	"github.com/bradleyjkemp/sigma-go/evaluator/modifiers"
)

// sigma-go v0.6.6 が評価できない書き方を、コンパイル時に評価できる形へ書き換える。
//
// 実測 (2026-12-10、検証 EC2): #2395 で server-detect が相関の入力になる技法の
// Sigma を評価し始めた直後から、6 本が**イベントごとに**評価エラーを返していた
// （api・detection とも 30 分に約 1.3 万件の ERROR）。エラーのルールは一致しない
// ので、VSS の削除・回復環境の無効化・重要なタスクの無効化/削除はランサムウェア
// 相関に前兆として 1 度も届いていなかった。
//
//	`Image: null`              → expected scalar field matching value got: <nil>
//	`CommandLine|contains|windash` → comparator modifier contains must be the last modifier
//
// どちらも SigmaHQ では普通の書き方で、評価器の側が持っていない:
//
//   - null: 値の並びに nil が来ると getMatcherValues が断る。Sigma の意味は
//     「その欄が無い」（P4-38 で api の評価器を同じ意味に揃えた）。
//   - windash: 修飾子の表に無い。値を `-` `/` と各種ダッシュの組へ展開する
//     値の修飾子で、比較器（contains など）の後ろに書かれる。
//
// ★評価器の修飾子の検査は**評価のたびに**走る（evaluateSearch → GetComparator）。
// 読めない修飾子は、コンパイルは通ってイベントごとにエラーを出し続ける。
// だから書き換えた後に全部の修飾子を一度確かめ、読めないものはコンパイルの失敗
// （ロードのたびに 1 回、ルール名つきで WARN）にする。どちらでも一致はしないが、
// 後者なら 1 時間に 2.6 万行の ERROR にはならない。

// sigmaNullFieldPrefix は「その欄が無い」を表す合成の欄の名前の頭。評価の直前に
// イベントへ足す（absentFieldsOverlay）。ルールの欄名に `|` は現れないので衝突しない。
const sigmaNullFieldPrefix = "sigma-null|"

// windash の展開に使う文字。pySigma の SigmaWindowsDashModifier と同じ 5 つ。
var windashChars = []string{"-", "/", "\u2013", "\u2014", "\u2015"}

// 語の頭に立つ `-` / `/`（`/disable` の `/`、`-enc` の `-`）。pySigma と同じ形。
// 語の途中（`foo-bar`・`C:/x`）は入れ替えない。
var windashFlag = regexp.MustCompile(`(^|[^\w])[-/](\w)`)

// adaptSigmaRule は parsed を書き換え、合成した「欄が無い」の欄名（元の欄名）を返す。
func adaptSigmaRule(parsed *sigma.Rule) (nullFields []string, err error) {
	seen := map[string]bool{}
	for name, search := range parsed.Detection.Searches {
		var out []sigma.EventMatcher
		for _, em := range search.EventMatchers {
			expanded, err := adaptEventMatcher(em, seen)
			if err != nil {
				return nil, fmt.Errorf("search %s: %w", name, err)
			}
			out = append(out, expanded...)
		}
		search.EventMatchers = out
		parsed.Detection.Searches[name] = search
	}
	for f := range seen {
		nullFields = append(nullFields, f)
	}
	sort.Strings(nullFields)
	return nullFields, nil
}

// adaptEventMatcher は 1 つの EventMatcher（欄の AND）を書き換える。null と他の値が
// 混ざった欄（`Image: [null, ”]`）は「欄が無い OR 値が一致」なので、EventMatcher を
// 2 つ（OR）に分ける。複数の欄が混ざっていれば組み合わせの数だけ分かれる。
func adaptEventMatcher(em sigma.EventMatcher, seen map[string]bool) ([]sigma.EventMatcher, error) {
	results := []sigma.EventMatcher{{}}
	for _, fm := range splitWindashAll(em) {
		mods, err := adaptModifiers(&fm)
		if err != nil {
			return nil, err
		}
		fm.Modifiers = mods

		var rest []interface{}
		hasNull := false
		for _, v := range fm.Values {
			if v == nil {
				hasNull = true
				continue
			}
			rest = append(rest, v)
		}

		var alternatives []sigma.FieldMatcher
		if hasNull {
			seen[fm.Field] = true
			alternatives = append(alternatives, sigma.FieldMatcher{
				Field:  sigmaNullFieldPrefix + fm.Field,
				Values: []interface{}{"true"},
			})
		}
		if !hasNull || len(rest) > 0 {
			fm.Values = rest
			alternatives = append(alternatives, fm)
		}

		next := make([]sigma.EventMatcher, 0, len(results)*len(alternatives))
		for _, r := range results {
			for _, alt := range alternatives {
				c := make(sigma.EventMatcher, len(r), len(r)+1)
				copy(c, r)
				next = append(next, append(c, alt))
			}
		}
		results = next
	}
	return results, nil
}

// splitWindashAll は `|windash|all` の欄を、元の値ごとの欄（AND）に分ける。
//
// windash は 1 つの値を 5 つの綴りへ展開する。展開した値を 1 つの欄に並べたまま
// `all` を残すと「5 つの綴りを全部含む」を求めることになり、`-enc payload -nop` の
// ような普通のコマンドラインが一致しなくなる。綴りは値ごとに OR、`all` は元の値の
// あいだにだけ効く形にする（EventMatcher の中の欄は AND）。
func splitWindashAll(em sigma.EventMatcher) sigma.EventMatcher {
	var out sigma.EventMatcher
	for _, fm := range em {
		n := len(fm.Modifiers)
		windash := false
		for _, m := range fm.Modifiers {
			if strings.EqualFold(m, "windash") {
				windash = true
			}
		}
		if !windash || n == 0 || fm.Modifiers[n-1] != "all" {
			out = append(out, fm)
			continue
		}
		mods := append([]string(nil), fm.Modifiers[:n-1]...)
		for _, v := range fm.Values {
			out = append(out, sigma.FieldMatcher{Field: fm.Field, Modifiers: mods, Values: []interface{}{v}})
		}
	}
	return out
}

// adaptModifiers は windash を値の展開に置き換え、残った修飾子の並びを評価器が
// 読めるか確かめる。
func adaptModifiers(fm *sigma.FieldMatcher) ([]string, error) {
	var mods []string
	windash := false
	for _, m := range fm.Modifiers {
		if strings.EqualFold(m, "windash") {
			windash = true
			continue
		}
		mods = append(mods, m)
	}
	if windash {
		var vals []interface{}
		for _, v := range fm.Values {
			s, ok := v.(string)
			if !ok {
				vals = append(vals, v)
				continue
			}
			for _, w := range windashExpand(s) {
				vals = append(vals, w)
			}
		}
		fm.Values = vals
	}

	check := mods
	if n := len(check); n > 0 && check[n-1] == "all" {
		check = check[:n-1]
	}
	if _, err := modifiers.GetComparator(fm.Field, nil, check...); err != nil {
		return nil, fmt.Errorf("field %s|%s: %w", fm.Field, strings.Join(fm.Modifiers, "|"), err)
	}
	return mods, nil
}

// windashExpand は語の頭の `-` / `/` を 5 種の文字それぞれに置き換えた値を返す。
// 旗の位置ごとに独立に展開する。旗が無ければ元の値だけ。
func windashExpand(s string) []string {
	return expandWindashFlags(s, windashChars)
}

// 旗の位置ごとに独立に 5 種へ展開する（"/c powershell -enc" の元の綴りも残る）。
// 旗が windashMaxFlags を超える値は組み合わせが膨らむので、元の値と、全部を同じ文字に
// 揃えた 5 通りだけにする。
const windashMaxFlags = 3

func expandWindashFlags(p string, chars []string) []string {
	locs := windashFlag.FindAllStringSubmatchIndex(p, -1)
	if len(locs) == 0 {
		return []string{p}
	}
	pos := make([]int, len(locs))
	for i, l := range locs {
		pos[i] = l[3] // 1 番目の組の終わり = 旗の文字の位置（"-" も "/" も 1 バイト）
	}
	if len(pos) > windashMaxFlags {
		out := []string{p}
		for _, c := range chars {
			out = append(out, windashFlag.ReplaceAllString(p, "${1}"+c+"${2}"))
		}
		return out
	}
	out := []string{""}
	prev := 0
	for _, at := range pos {
		seg := p[prev:at]
		next := make([]string, 0, len(out)*len(chars))
		for _, o := range out {
			for _, c := range chars {
				next = append(next, o+seg+c)
			}
		}
		out = next
		prev = at + 1
	}
	for i := range out {
		out[i] += p[prev:]
	}
	return out
}

// absentFieldsOverlay は、ルールが null で問う欄ごとに「欄が無いか」を合成の欄として
// 足したイベントを返す。欄の対応表があれば、対応先の**どれにも**値が無いときだけ
// 「無い」。対応先の 1 つでも値があれば欄はある（評価器は対応先を OR で見るので、
// 合成せずに nil を "null" と比べると「別名の 1 つが無い」だけで一致してしまう）。
//
// 呼び出し元のイベントは書き換えない（同じ map を他のルール・他の消費者が読む）。
func absentFieldsOverlay(event map[string]interface{}, nullFields []string, config sigma.Config) map[string]interface{} {
	out := make(map[string]interface{}, len(event)+len(nullFields))
	for k, v := range event {
		out[k] = v
	}
	for _, f := range nullFields {
		targets := config.FieldMappings[f].TargetNames
		if len(targets) == 0 {
			targets = []string{f}
		}
		absent := true
		for _, t := range targets {
			if v, ok := event[t]; ok && v != nil {
				absent = false
				break
			}
		}
		if absent {
			out[sigmaNullFieldPrefix+f] = "true"
		}
	}
	return out
}

// literalPlaceholder は `%Public%` のような値を文字どおりに返す。
//
// sigma-go は `%…%` で囲まれた値を**修飾子に関係なく**プレースホルダとして展開
// しようとし、展開器が無いと評価のたびにエラーを返す（`can't expand %Public%`）。
// Sigma ではプレースホルダは `|expand` を付けたときだけで、付いていない `%Public%`
// は Windows の環境変数を含む文字どおりのコマンドラインを指す。`|expand` は評価器が
// 読めない修飾子なのでコンパイルで落ちる（adaptModifiers）ので、ここに来るのは
// 文字どおりの値だけ。
func literalPlaceholder(_ context.Context, value string) ([]string, error) {
	return []string{value}, nil
}
