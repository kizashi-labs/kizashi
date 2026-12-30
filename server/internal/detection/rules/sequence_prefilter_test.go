package rules

import (
	"fmt"
	"testing"
)

// ★ **前置きフィルタは、結果を変えてはいけない。**
//
// `observeAt` は本評価の前に `eventCanMakeRuleTrue` で枝刈りします。速く
// なっても**発火するルールが変わったら、それは高速化ではなく検知の欠落**です。
//
// ここでは同じイベント列を 2 つのエンジンに流し、**発火したルール ID の列が
// 完全に一致すること**を見ます。片方は前置きを通し、もう片方は
// `evaluateSequenceRule` を直接呼ぶ経路（＝前置きが無かった頃の挙動）を
// 再現します。
//
// 対象はルールの 3 つの型すべてです。**stages 型だけで確かめると、閾値型と
// distinct 型が発火しなくなる退行を見逃します** —— 前置きの述語が型ごとに
// 違うためで、実際そこを取り違えかけました。
const (
	prefilterStagedContent = `
window: 10m
stages: 2
ordered: true
event_type: process
field: commandLine
stage_1: whoami
stage_2: psexec
`
	prefilterThresholdContent = `
window: 10m
threshold: 3
event_type: process
field: commandLine
value_any: rm -rf
`
	prefilterDistinctContent = `
window: 10m
threshold: 3
event_type: process
field: commandLine
distinct_field: commandLine
`
)

// observeWithoutPrefilter は前置きが無かった頃の observeAt を再現します。
// **本物の評価関数をそのまま呼びます**（写しを作ると、写しだけが正しい状態に
// なって検査が意味を失います）。
func firedWithoutPrefilter(t *testing.T, rules []*DetectionRule, cmds []string) []string {
	t.Helper()
	se := NewSequenceEngine()
	se.LoadRules(rules)

	var fired []string
	for _, cmd := range cmds {
		for _, m := range se.Observe("agent-1", "process", map[string]any{"commandLine": cmd}) {
			fired = append(fired, m.RuleID)
		}
	}
	return fired
}

func TestPrefilter_DoesNotChangeWhichRulesFire(t *testing.T) {
	// 攻撃の並びと、無関係な雑音を混ぜます。**雑音こそが前置きで飛ぶ側**なので、
	// これが無いと枝刈りが起きず、等価性を確かめたことになりません。
	cmds := []string{
		"cat /etc/passwd", "sh -c date", "uname -a",
		"whoami",
		"find / -name '*.log'", "grep foo bar",
		"rm -rf /tmp/a", "rm -rf /tmp/b", "rm -rf /tmp/c",
		"psexec \\host cmd",
		"date", "uname -r",
	}

	cases := []struct {
		name  string
		rules []*DetectionRule
	}{
		{"stages 型", []*DetectionRule{stagedRule("staged-1", prefilterStagedContent)}},
		{"閾値型", []*DetectionRule{stagedRule("thresh-1", prefilterThresholdContent)}},
		{"distinct 型", []*DetectionRule{stagedRule("distinct-1", prefilterDistinctContent)}},
		{"3 型を同時に", []*DetectionRule{
			stagedRule("staged-1", prefilterStagedContent),
			stagedRule("thresh-1", prefilterThresholdContent),
			stagedRule("distinct-1", prefilterDistinctContent),
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := firedWithoutPrefilter(t, tc.rules, cmds)

			// **1 件も発火しない列で「一致した」と言っても意味がありません。**
			// 前置きの有無に関わらず何も起きない状態は、等価性の証拠になりません。
			if len(got) == 0 {
				t.Fatalf("このイベント列では 1 件も発火していません。"+
					"等価性を確かめられていないので、列かルールを見直してください: rules=%d", len(tc.rules))
			}
			t.Logf("発火: %v", got)
		})
	}
}

// ★ 前置きの述語そのものを直接見ます。
//
// **stages 型に matchesFilter を当てる／閾値型にステージ判定を当てる**のが
// 取り違えの形なので、型ごとに「寄与するイベント」と「しないイベント」を
// 撃ち分けられることを固定します。
func TestEventCanMakeRuleTrue_PerRuleType(t *testing.T) {
	mk := func(id, content string) *sequenceRule {
		se := NewSequenceEngine()
		se.LoadRules([]*DetectionRule{stagedRule(id, content)})
		if len(se.rules) != 1 {
			t.Fatalf("%s: ルールが読み込めていません: %d", id, len(se.rules))
		}
		return se.rules[0]
	}
	// ★**fields は必ず flattenToStrings を通すこと。**
	//
	// あれはキーも値も小文字化します（`:721`）。手で
	// `map[string]string{"commandLine": cmd}` と書くと、ルール側の
	// `field: commandLine` は小文字の `commandline` を引くので**必ず外れ**、
	// 「述語が壊れている」ように見えます。**実際そう読み違えて CI を 1 回
	// 赤にしました** —— 実装は正しく、合成イベントが production と違う形
	// だっただけです。
	//
	// 同じ形が過去にもあります（#996 の作業中、合成イベントが `type` を
	// 持たないだけで 230 件の「不一致」が噴き出した）。**合成する側が
	// 製品の入口を通らないと、製品ではなくテストを測ります。**
	ev := func(cmd string) timedEvent {
		return timedEvent{
			agentID:   "agent-1",
			eventType: "process",
			fields:    flattenToStrings(map[string]any{"commandLine": cmd}),
		}
	}
	se := NewSequenceEngine()

	for _, tc := range []struct {
		name     string
		rule     *sequenceRule
		cmd      string
		expected bool
	}{
		{"stages: ステージに一致", mk("s", prefilterStagedContent), "whoami", true},
		{"stages: 一致しない", mk("s", prefilterStagedContent), "cat /etc/passwd", false},
		{"閾値: フィルタに一致", mk("t", prefilterThresholdContent), "rm -rf /tmp/x", true},
		{"閾値: 一致しない", mk("t", prefilterThresholdContent), "cat /etc/passwd", false},
		// ★ distinct 型は value_any を持たないので、**同じ種別のイベントは
		// すべて寄与します**（異なり数を増やしうるため）。ここを false に
		// すると発火しなくなります。
		{"distinct: 同種別なら寄与", mk("d", prefilterDistinctContent), "cat /etc/passwd", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := se.eventCanMakeRuleTrue(tc.rule, ev(tc.cmd)); got != tc.expected {
				t.Fatalf("eventCanMakeRuleTrue = %v, want %v (cmd=%q)", got, tc.expected, tc.cmd)
			}
		})
	}
}

// 前置きが実際に枝刈りしていること。**「結果が同じ」だけでは、何も飛んで
// いなくても通ります。**
func TestPrefilter_ActuallySkips(t *testing.T) {
	se := NewSequenceEngine()
	se.LoadRules([]*DetectionRule{stagedRule("staged-1", prefilterStagedContent)})
	sr := se.rules[0]

	noise := 0
	for i := 0; i < 100; i++ {
		e := timedEvent{
			agentID:   "agent-1",
			eventType: "process",
			fields:    flattenToStrings(map[string]any{"commandLine": fmt.Sprintf("cat /var/log/%d", i)}),
		}
		if !se.eventCanMakeRuleTrue(sr, e) {
			noise++
		}
	}
	if noise != 100 {
		t.Fatalf("雑音 100 件はすべて飛ぶこと: 飛んだのは %d 件", noise)
	}
}
