package detection

import "testing"

// 実際に誤検知を出していたルールの条件式で判定できること。
//
// 検証EC2 で 24 時間に 1,070 件（全アラートの約 29%）を出していた 2 ルールの
// 条件式そのものです。**肯定条件が 1 つもありません。**
func TestNegativeOnlyDetectsTheRulesThatActuallyMisfired(t *testing.T) {
	for _, c := range []struct{ name, cond string }{
		{"Execution Of Non-Existing File",
			"not 1 of filter_main_* and not 1 of filter_optional_*"},
		{"Execution of Suspicious File Type Extension",
			"not known_image_extension and not 1 of filter_main_* and not 1 of filter_optional_*"},
	} {
		if !isNegativeOnlyCondition(c.cond) {
			t.Errorf("%s を否定条件のみと判定できません: %q\n"+
				"  **この形が、場を持たないイベントの全件に当たります**", c.name, c.cond)
		}
	}
}

// 肯定条件があるルールは弾かないこと。
//
// **弾きすぎる方が危険です。** カテゴリゲート全体はまだ shadow のままで
// （P4-9）、ここで広げると監査を経ずに検知を落とすことになります。
func TestPositiveConditionsAreNotGated(t *testing.T) {
	for _, cond := range []string{
		"selection",
		"selection and not filter",
		"selection_img and selection_cli and not 1 of filter_*",
		"1 of selection_*",
		"1 of selection_* and not 1 of filter_*",
		"selection or selection2",
	} {
		if isNegativeOnlyCondition(cond) {
			t.Errorf("肯定条件があるのに弾いています: %q", cond)
		}
	}
}

// 括弧が入る条件は判定しないこと（＝弾かない）。
//
// 項の切り出しが当てにならないので、**曖昧なら肯定条件ありと見なします。**
func TestParenthesisedConditionsAreLeftAlone(t *testing.T) {
	for _, cond := range []string{
		"not (filter_a or filter_b)",
		"(not filter_a) and (not filter_b)",
	} {
		if isNegativeOnlyCondition(cond) {
			t.Errorf("括弧つきの条件を弾いています: %q。"+
				"**曖昧なものは弾かない側に倒します**", cond)
		}
	}
}

// 空の条件を「否定のみ」と読まないこと。
func TestEmptyConditionIsNotNegativeOnly(t *testing.T) {
	for _, cond := range []string{"", "   "} {
		if isNegativeOnlyCondition(cond) {
			t.Errorf("空の条件を弾いています: %q", cond)
		}
	}
}

// 大文字・余分な空白でも判定できること。
func TestConditionParsingIsForgiving(t *testing.T) {
	if !isNegativeOnlyCondition("  NOT 1 OF filter_main_*   AND   not filter_x  ") {
		t.Error("大文字や余分な空白で判定を落としています")
	}
}

// **弾くのはカテゴリが合わないときだけ**であること。
//
// 否定条件のみのルールでも、本来のカテゴリのイベントには従来どおり当たります
// —— そこが「検知は落ちない」根拠です。この検査は評価器の側の配線を見ます。
func TestGateOnlyAppliesOutsideTheCategory(t *testing.T) {
	// process_creation のルールは process イベントとは両立する。
	if !categoryCompatible("process", "process_creation") {
		t.Fatal("process イベントと process_creation が両立しません。前提が崩れています")
	}
	// image_load / file / network とは両立しない（実際に誤検知が出ていた組み合わせ）。
	for _, et := range []string{"image_load", "file", "network", "dns", "registry"} {
		if categoryCompatible(et, "process_creation") {
			t.Errorf("%s と process_creation が両立してしまっています", et)
		}
	}
}
