package detection

import (
	"sync"
	"testing"
)

// ゲートの env var 解釈。**既定は ON。**
//
// 以前の名前は TestCategoryGateDefaultsOff で、「既定 OFF」を固定していた。
// その間、ON はルート compose の `:-1` だけが作っており、compose を経由しない
// 配備（`deploy/docker-compose.prod.yml`・Helm）は黙って shadow で動いていた。
// 検証 EC2 で 3 か月 ON のまま測り、捨てた一致に真陽性が無いことを確かめて
// 反転させた（台帳 P4-9、2026-12-05）。
//
// ★**空と知らない値が ON であること**が要点。肯定語だけを ON にすると、
// 変数を配らない経路がまた shadow に落ちる。
func TestCategoryGateDefaultsOn(t *testing.T) {
	for _, v := range []string{"", "  ", "1", "true", "yes", "on", "ON", " True ", "enforce", "2"} {
		t.Setenv(categoryGateEnvVar, v)
		if !categoryGateEnvSet() {
			t.Errorf("%q でゲートが有効になりません。**既定は ON です**", v)
		}
	}
	for _, v := range []string{"0", "false", "no", "off", "shadow", " OFF ", "False"} {
		t.Setenv(categoryGateEnvVar, v)
		if categoryGateEnvSet() {
			t.Errorf("%q でゲートが止まりません。**戻す手段が効かないと、"+
				"想定外の取りこぼしを再ビルドなしに戻せません**", v)
		}
	}
}

// カテゴリ不一致の一致を、ゲート ON のときだけ捨てること。
//
// **これが本体の検査です。** 解釈だけを見ても「配線されているか」は分かりま
// せん。実際に評価器を通して、同じルール・同じイベントで結果が変わることを
// 見ます。
//
// 使うのは実際に誤検知を出していた形そのもの —— process_creation のルールが
// image_load イベントに当たるケース。image_load では Image が process_name で
// 埋まる（alert_pipeline.go:1376）ため、svchost が DLL を読むたびに一致します。
func TestCategoryGateDropsMismatchOnlyWhenEnabled(t *testing.T) {
	const rule = `
title: Uncommon Svchost Parent Process (test)
logsource:
  category: process_creation
detection:
  selection:
    Image|endswith: '\svchost.exe'
  condition: selection
level: medium
`
	mismatched := map[string]interface{}{
		"type":  "image_load",
		"Image": `C:\Windows\System32\svchost.exe`,
	}
	compatible := map[string]interface{}{
		"type":  "process",
		"Image": `C:\Windows\System32\svchost.exe`,
	}

	withGate := func(on bool) func(map[string]interface{}) []SigmaMatch {
		return func(ev map[string]interface{}) []SigmaMatch {
			if on {
				t.Setenv(categoryGateEnvVar, "1")
			} else {
				t.Setenv(categoryGateEnvVar, "0")
			}
			// sync.Once はプロセス内で 1 回しか走らないので、読み直させる。
			categoryGateOnce = sync.Once{}
			categoryGateOn = false

			e := NewSigmaEvaluator()
			if err := e.LoadRule(rule); err != nil {
				t.Fatalf("テスト用ルールを読み込めません: %v", err)
			}
			return e.EvaluateEvent(ev)
		}
	}

	// 前提: ゲート OFF なら不一致でも一致する（＝これが現状の誤検知）。
	// ここが 0 件だと、後続の「ON で 0 件」が **ゲートの効果ではなく
	// そもそも一致していないだけ** になる。
	if got := withGate(false)(mismatched); len(got) != 1 {
		t.Fatalf("ゲート OFF で不一致イベントに一致しません (%d 件)。"+
			"**前提が崩れているので、この検査は何も証明しません**", len(got))
	}

	if got := withGate(true)(mismatched); len(got) != 0 {
		t.Errorf("ゲート ON なのに不一致イベントの一致を捨てていません (%d 件)", len(got))
	}

	// カテゴリが合うイベントは、ゲート ON でも従来どおり一致すること。
	// **落ちる検知が無い**ことの根拠がここです。
	if got := withGate(true)(compatible); len(got) != 1 {
		t.Errorf("ゲート ON で、カテゴリの合うイベントまで捨てています (%d 件)。"+
			"**これは検知の消失です**", len(got))
	}

	// 後片付け: 他の検査のために、次の呼び出しで env を読み直させる。
	categoryGateOnce = sync.Once{}
	categoryGateOn = false
}
