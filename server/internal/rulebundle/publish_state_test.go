package rulebundle

import "testing"

func TestHasUnpublishedChanges(t *testing.T) {
	for _, c := range []struct {
		name  string
		state PublishState
		want  bool
	}{
		{"一度も公開していない", PublishState{Current: "aaa", Published: "", RuleCount: 3}, true},
		{"公開済みで差分なし", PublishState{Current: "aaa", Published: "aaa", RuleCount: 3}, false},
		{"編集して未公開", PublishState{Current: "bbb", Published: "aaa", RuleCount: 3}, true},
		// **0 本のときに「未公開あり」と出し続けると、出し続けること自体が
		// 無視される。** 配るものが無いので false。
		{"ルールが 0 本", PublishState{Current: "empty", Published: "", RuleCount: 0}, false},
		// 公開した後に全部無効にした。端末は前の一式で動き続けている
		{"公開後に全部無効にした", PublishState{Current: "empty", Published: "aaa", RuleCount: 0}, true},
	} {
		if got := c.state.HasUnpublishedChanges(); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
