package detection

import "gopkg.in/yaml.v3"

// RuleLogsourceCategory は `logsource.category` をそのまま返す。
// 2 つ目の戻り値は YAML が読めたかどうか。
//
// ★**`RuleCategory` と混同しないこと（Codex の指摘、2026-11-16）。**
// あちらは curate の集計用で、`category` が無いときに `service:security` /
// `product:windows` / `(none)` / `(unparseable)` という**実在しないカテゴリ名**を
// 返す。それを `CategoryHasInput` に渡すと `eventTypeCategories` に無いので
// **常に「入力なし」になる** —— イベントが届いているルールまで死んだと
// 報告し、その中に severity 8 以上が 1 本でもあれば道具が誤って落ちる。
//
// 実測 2026-11-16 の検証 EC2 では、`category:` を持たない有効ルールが 10 本
// あり（最大 severity 9・自動隔離つき）、**そのまま誤報になるところだった。**
//
// 評価器（`categoryCompatible`）は空のカテゴリを「何にでも合う」として扱う。
// 入力の有無を見る側も同じ扱いにする —— **カテゴリを宣言していないルールに
// ついて「入力が無い」とは言えない。**
func RuleLogsourceCategory(ruleYAML string) (string, bool) {
	var doc struct {
		Logsource struct {
			Category string `yaml:"category"`
		} `yaml:"logsource"`
	}
	if err := yaml.Unmarshal([]byte(ruleYAML), &doc); err != nil {
		return "", false
	}
	return doc.Logsource.Category, true
}
