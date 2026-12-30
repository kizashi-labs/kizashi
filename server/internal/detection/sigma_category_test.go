package detection

import "testing"

func TestCategoryCompatible(t *testing.T) {
	cases := []struct {
		name       string
		eventType  string
		ruleCat    string
		compatible bool
	}{
		{"process/process_creation matches", "process", "process_creation", true},
		{"registry/registry_event matches", "registry", "registry_event", true},
		{"file covers file_event", "file", "file_event", true},
		{"file covers file_access", "file", "file_access", true},
		{"credential_access maps to process_access", "credential_access", "process_access", true},
		{"named_pipe maps to pipe_created", "named_pipe", "pipe_created", true},
		{"wmi_activity maps to wmi_event", "wmi_activity", "wmi_event", true},
		{"empty rule category is always compatible", "image_load", "", true},
		{"empty rule category compatible with unknown type too", "totally_unknown_type", "", true},
		{"network_connection rule vs image_load event mismatches (the 2026-07-20 live bug)", "image_load", "network_connection", false},
		{"process_creation rule vs registry event mismatches", "registry", "process_creation", false},
		{"unknown event type is incompatible with any declared category", "process_block", "process_creation", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := categoryCompatible(tc.eventType, tc.ruleCat)
			if got != tc.compatible {
				t.Errorf("categoryCompatible(%q, %q) = %v, want %v", tc.eventType, tc.ruleCat, got, tc.compatible)
			}
		})
	}
}

// TestEvaluateEvent_CategoryMismatchFollowsTheGate pins what a category
// mismatch DOES, in both of the two states the product can be in.
//
// 以前この検査は「shadow であること」だけを固定していた。#972 でスイッチ
// (EDR_SIGMA_CATEGORY_GATE) が入り、shadow は既定であって唯一の姿では
// なくなったので、名前も判定も実態に合わせる。
//
// **両方向を見るのが要点。** 片方だけ（例えば shadow 側だけ）を固定すると、
// スイッチを ON にした構成では検査そのものが嘘になり、実際 ON で回すと
// この検査は落ちていた —— 「有効化すると壊れるものがある」という誤った
// 証拠として読めてしまう。落ちていたのは製品ではなく、片側しか知らない
// 検査のほうだった。
//
// Reproduces the live 2026-07-20 shape (a network_connection-scoped rule
// matching purely on a shared field name against an image_load event).
func TestEvaluateEvent_CategoryMismatchFollowsTheGate(t *testing.T) {
	rule := `
title: Network rule with a field that also appears on image_load events
level: medium
logsource:
  product: windows
  category: network_connection
detection:
  selection:
    Image|endswith: \notepad.exe
  condition: selection
`
	e := loadOne(t, rule)
	event := map[string]interface{}{
		"type":  "image_load", // NOT network_connection -- the mismatch under test
		"Image": `C:\Windows\System32\notepad.exe`,
	}
	got := matched(e, event)
	if want := !categoryGateEnvSet(); got != want {
		if want {
			t.Fatalf("shadow mode (%s=0) must NOT filter a category-mismatched "+
				"match -- expected the rule to still fire, fired=%v", categoryGateEnvVar, got)
		}
		t.Fatalf("%s 有効（既定）のときは不一致の一致を捨てること -- expected the rule NOT to "+
			"fire, fired=%v", categoryGateEnvVar, got)
	}
}

func TestEvaluateEvent_CategoryMatchStillFires(t *testing.T) {
	rule := `
title: Process rule
level: medium
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: \cmd.exe
  condition: selection
`
	e := loadOne(t, rule)
	event := map[string]interface{}{
		"type":  "process",
		"Image": `C:\Windows\System32\cmd.exe`,
	}
	if !matched(e, event) {
		t.Fatal("expected a category-compatible match to fire")
	}
}

// ★ **`type` を持たないイベントは、カテゴリを宣言した全ルールを失います。**
//
// `categoryCompatible` は `eventTypeCategories` に無い種別を「どのカテゴリとも
// 非両立」として fail-closed で捨てます。空文字も「無い種別」なので、
// **カテゴリを書いたルールが api 側だけで一斉に消えます。**
//
// これは production では起きていません（実イベントは `type` を持つ）。しかし
// 過去に **合成イベントが `type` を持たないだけで 230 件の「不一致」が噴き出し、
// ルールの意味の違いに見えた**ことがあります（#996 の作業中、テスト 4 本が
// この穴を持っていた）。shadow の間は誰も種別を見ないので、**穴を持ったテストは
// 緑のまま通ります。**
//
// ここで固定するのは「そうなっていること」であって、「そうあるべき」ではあり
// ません。素通しに倒すかどうかは未決です。**決めるまでの間、静かに変わらない
// ようにします。**
//
// 弾いた分は `edr_sigma_category_gated_total{event_type=""}` に出るので、
// 本番で起きれば指標から分かります（ラベルが空文字になるのが目印）。
func TestEvaluateEvent_EmptyEventTypeLosesCategorisedRules(t *testing.T) {
	rule := `
title: Rule that declares a category
level: medium
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    Image|endswith: \cmd.exe
  condition: selection
`
	e := loadOne(t, rule)

	// 同じイベントで `type` の有無だけを変えます。
	with := map[string]interface{}{
		"type":  "process",
		"Image": `C:\Windows\System32\cmd.exe`,
	}
	without := map[string]interface{}{
		"Image": `C:\Windows\System32\cmd.exe`,
	}

	if !matched(e, with) {
		t.Fatal("前提が崩れています: type があれば発火するはず")
	}

	got := matched(e, without)
	if want := !categoryGateEnvSet(); got != want {
		if want {
			t.Fatalf("shadow (%s=0) では type が空でも落とさないこと -- fired=%v",
				categoryGateEnvVar, got)
		}
		t.Fatalf("%s 有効（既定）のとき、type が空だとカテゴリ付きルールは消えます。"+
			"**この検査が落ちたのは挙動が変わった合図です** —— 素通しに倒したの"+
			"であれば、この検査もその決定に合わせて書き換えてください -- fired=%v",
			categoryGateEnvVar, got)
	}
}

// カテゴリを宣言していないルールは、`type` が空でも影響を受けません。
// **失われるのは「カテゴリを書いたルール」だけ**、という範囲を固定します。
func TestEvaluateEvent_EmptyEventTypeKeepsUncategorisedRules(t *testing.T) {
	rule := `
title: Rule with no logsource.category
level: medium
logsource:
  product: windows
detection:
  selection:
    Image|endswith: \cmd.exe
  condition: selection
`
	e := loadOne(t, rule)
	event := map[string]interface{}{
		"Image": `C:\Windows\System32\cmd.exe`,
	}
	if !matched(e, event) {
		t.Fatal("カテゴリを宣言していないルールは type が空でも発火すること")
	}
}
