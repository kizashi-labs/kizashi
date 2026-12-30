package detection

import "strings"

// isNegativeOnlyCondition reports whether a Sigma condition consists of nothing
// but negated terms — no positive selection at all.
//
// **肯定条件を持たないルールは、場のないイベントで全件に当たります。**
//
//	Execution Of Non-Existing File:
//	  condition: not 1 of filter_main_* and not 1 of filter_optional_*
//	  filter_main_image_absolute_path:  Image|contains: '\'
//
// `process` イベントは Image を持つので除外が効き、発火しません。ところが
// `image_load` や `file` や `network` のイベントは Image を持たないので
// **除外が効かず、そのイベント種別の全件で発火します。**
//
// 検証EC2 の実測 (2026-09-02、直近1時間):
//
//	rule_category=process_creation event_type=image_load   10,172 件
//	rule_category=process_creation event_type=file          6,378 件
//	rule_category=process_creation event_type=network         432 件
//
// 24 時間のアラート 3,687 件のうち **1,070 件（約 29%）** がこの 6 ルール由来
// でした。いずれも誤検知です。
//
// **これは正当なカテゴリ跨ぎではありません。** 否定条件を「その場が存在しない
// イベント」に適用した副作用です。だから category ゲート全体（P4-9、shadow の
// まま）とは切り離して、この形のルールだけを狭く弾きます。
//
// 判定は素朴に「and / or で割った項がすべて not で始まるか」です。**曖昧なら
// 肯定条件ありと見なします**（false を返す）—— 弾きすぎるより、弾かない方が
// 安全な向きです。
func isNegativeOnlyCondition(cond string) bool {
	c := strings.ToLower(strings.TrimSpace(cond))
	if c == "" {
		return false
	}
	// 括弧が入ると項の切り出しが当てにならないので、判定しません。
	if strings.ContainsAny(c, "()") {
		return false
	}
	// `and`/`or` で分ける。`not` は項の側に残ります。
	c = strings.ReplaceAll(c, " or ", " and ")
	terms := strings.Split(c, " and ")

	sawTerm := false
	for _, t := range terms {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		sawTerm = true
		if !strings.HasPrefix(t, "not ") {
			return false
		}
	}
	return sawTerm
}
