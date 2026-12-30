package rules

import "github.com/bradleyjkemp/sigma-go/evaluator/modifiers"

// 欄が無い（nil）ことを、文字列 "<nil>" として比べない。
//
// sigma-go v0.6.6 の contains / startswith / endswith / re は、値を fmt.Sprint で文字列に
// してから比べる。nil は "<nil>" になるので、`CommandLine|contains: '>'` が**どのイベントにも**
// 一致していた。欄の対応表に別名が並ぶと（commandLine / CommandLine / command_line）、本体が
// あっても無い別名の側で当たる。
//
// 実測 (2026-12-26、検証 EC2): 有効な Sigma 2,291 本のうち 7 本がこの形の条件を持つ。どれも
// `>`（リダイレクト）で、除外を打ち消す側に使うと誤検知が残り、選ぶ側に使うと余計に鳴る。
// 既定では DB の Sigma は server-api が評価し、server-detect が評価する相関用の 39 本には
// 含まれないので、表に出るのは EDR_SIGMA_DB_RULES=0 で評価を server-detect へ移したとき。
//
// 比較器を差し替えるオプションが sigma-go に無いので、評価器が引く表を起動時に包む。
// 「欄が無い」を問う `null` は別の仕組み（absentFieldsOverlay）で、ここは通らない。
type nilSafeComparator struct{ inner modifiers.Comparator }

func (c nilSafeComparator) Matches(actual, expected any) (bool, error) {
	if actual == nil {
		return false, nil
	}
	return c.inner.Matches(actual, expected)
}

func init() {
	for _, name := range []string{"contains", "startswith", "endswith", "re"} {
		modifiers.Comparators[name] = nilSafeComparator{inner: modifiers.Comparators[name]}
	}
}
