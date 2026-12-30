package detection

import (
	"strings"
	"testing"
)

func TestCustomRuleNeverMatches(t *testing.T) {
	ok := []CustomRuleCondition{{Field: "process_name", Operator: "eq", Value: "nc"}}
	for _, tc := range []struct {
		name, eventType string
		conds           []CustomRuleCondition
		want            string // 空なら「鳴りうる」
	}{
		{"正しいルール", "process", ok, ""},
		{"種別の空は全種別", "", ok, ""},
		{"種別の大文字小文字は評価側も見ない", "Process", ok, ""},
		{"以前の画面が送っていた種別", "process_event", ok, "process_event"},
		{"条件なし", "process", nil, "条件が 1 つもありません"},
		{"項目名なし", "process", []CustomRuleCondition{{Operator: "eq", Value: "x"}}, "項目名"},
		{"以前の画面が送っていた演算子", "process", []CustomRuleCondition{{Field: "a", Operator: "equals", Value: "x"}}, "equals"},
		{"数値でない比較", "network", []CustomRuleCondition{{Field: "dst_port", Operator: "gt", Value: "abc"}}, "数値"},
		{"壊れた正規表現", "process", []CustomRuleCondition{{Field: "a", Operator: "regex", Value: "("}}, "正規表現"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := strings.Join(CustomRuleNeverMatches(tc.eventType, tc.conds), "; ")
			if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
				t.Errorf("got %q, want に %q を含むこと", got, tc.want)
			}
		})
	}
}
