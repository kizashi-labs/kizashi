package rules

import (
	"context"
	"strings"
	"testing"
)

// 検証 EC2 で 2026-12-10 14:00Z から毎イベント評価エラーを出していた 6 本のうち、
// 2 種の失敗それぞれの形を写した（SigmaHQ の原文から detection だけを縮めた）。

// `Suspicious Volume Shadow Copy Vssapi.dll Load` ほか 3 本の形。
// filter_main_null_image が `Image: null` を書いている。
const vssLoadRule = `title: Suspicious Volume Shadow Copy Vssapi.dll Load
id: 37774c23-25a1-4adb-bb6d-8bb9fd59c0f8
logsource:
  category: image_load
  product: windows
detection:
  selection:
    ImageLoaded|endswith: '\vssapi.dll'
  filter_main_legit:
    Image|startswith: 'C:\Windows\'
    Image|endswith: '\vssvc.exe'
  filter_main_null_image:
    Image: null
  filter_main_empty:
    Image: ''
  condition: selection and not 1 of filter_main_*
level: high`

// `Windows Recovery Environment Disabled Via Reagentc` の形。
// `CommandLine|contains|windash` を書いている。
const reagentcRule = `title: Windows Recovery Environment Disabled Via Reagentc
id: db1c21e4-cd66-4b4e-85ca-590f0780529c
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    - Image|endswith: '\reagentc.exe'
    - OriginalFileName: 'reagentc.exe'
  selection_cli:
    CommandLine|contains|windash: '/disable'
  condition: all of selection_*
level: medium`

func evalCompat(t *testing.T, content string, event map[string]interface{}) bool {
	t.Helper()
	e := NewRuleEngine()
	r := &DetectionRule{ID: "r", Name: "r", Type: "sigma", Content: content, Enabled: true}
	cs, err := compileSigmaRule(r, e.config)
	if err != nil {
		t.Fatalf("コンパイルできない: %v", err)
	}
	e.sigma["r"] = cs
	matched, err := e.evaluateSigma(context.Background(), "r", event)
	if err != nil {
		t.Fatalf("評価エラー（直す前に検証 EC2 でイベントごとに出ていたもの）: %v", err)
	}
	return matched
}

func TestSigmaNull_MeansTheFieldIsAbsent(t *testing.T) {
	// 怪しいプロセスが vssapi.dll を読んだ: 鳴る。
	if !evalCompat(t, vssLoadRule, map[string]interface{}{
		"image_loaded": `C:\Windows\System32\vssapi.dll`,
		"imagePath":    `C:\Users\Public\evil.exe`,
	}) {
		t.Error("Image がある怪しい読み込みで鳴らない（null のフィルタが常に効いている）")
	}
	// Image が無い: Sigma の意味では filter_main_null_image に当たり、鳴らない。
	if evalCompat(t, vssLoadRule, map[string]interface{}{
		"image_loaded": `C:\Windows\System32\vssapi.dll`,
	}) {
		t.Error("Image の無いイベントを filter_main_null_image が除外していない")
	}
	// 値が nil でも「無い」。
	if evalCompat(t, vssLoadRule, map[string]interface{}{
		"image_loaded": `C:\Windows\System32\vssapi.dll`,
		"imagePath":    nil,
	}) {
		t.Error("Image が nil のイベントを null のフィルタが除外していない")
	}
	// 正規の vssvc.exe: filter_main_legit で鳴らない。
	if evalCompat(t, vssLoadRule, map[string]interface{}{
		"image_loaded": `C:\Windows\System32\vssapi.dll`,
		"imagePath":    `C:\Windows\System32\vssvc.exe`,
	}) {
		t.Error("正規の vssvc.exe で鳴った")
	}
}

// Image は 4 つの名前（imagePath, Image, image_path, process_image_path）に対応する。
// 評価器は対応先を OR で見るので、素朴に nil を "null" と比べると「別名の 1 つが
// 無い」だけで null のフィルタに当たり、ルールが一度も鳴らなくなる。
func TestSigmaNull_AnyMappedAliasPresentMeansPresent(t *testing.T) {
	if !evalCompat(t, vssLoadRule, map[string]interface{}{
		"image_loaded": `C:\Windows\System32\vssapi.dll`,
		"image_path":   `C:\Users\Public\evil.exe`, // imagePath は無い
	}) {
		t.Error("別名の 1 つにだけ Image があるとき、欄が無いと読んで除外した")
	}
}

func TestSigmaNull_MixedWithOtherValues(t *testing.T) {
	rule := `title: mixed
logsource:
  category: process_creation
detection:
  selection:
    CommandLine|contains: 'x'
  filter:
    ParentImage:
      - null
      - 'C:\ok.exe'
  condition: selection and not filter
level: low`
	cases := []struct {
		name  string
		event map[string]interface{}
		want  bool
	}{
		{"親が無い（null に当たる）", map[string]interface{}{"commandLine": "x"}, false},
		{"親が許可した値", map[string]interface{}{"commandLine": "x", "parent_image": `C:\ok.exe`}, false},
		{"親が別の値", map[string]interface{}{"commandLine": "x", "parent_image": `C:\bad.exe`}, true},
	}
	for _, c := range cases {
		if got := evalCompat(t, rule, c.event); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestSigmaWindash_MatchesEveryDashForm(t *testing.T) {
	for _, cmd := range []string{
		`reagentc.exe /disable`,
		`reagentc.exe -disable`,
		"reagentc.exe \u2013disable",
	} {
		if !evalCompat(t, reagentcRule, map[string]interface{}{
			"imagePath":   `C:\Windows\System32\reagentc.exe`,
			"commandLine": cmd,
		}) {
			t.Errorf("%q で鳴らない", cmd)
		}
	}
	if evalCompat(t, reagentcRule, map[string]interface{}{
		"imagePath":   `C:\Windows\System32\reagentc.exe`,
		"commandLine": `reagentc.exe /info`,
	}) {
		t.Error("/info で鳴った")
	}
}

func TestWindashExpand_OnlyFlagsAtWordStart(t *testing.T) {
	got := windashExpand("/disable")
	if len(got) != 5 || got[0] != "-disable" || got[1] != "/disable" {
		t.Errorf("/disable の展開: %q", got)
	}
	// 語の途中の - / は旗ではない（pySigma の `\B[-/]\b` と同じ）。
	if got := windashExpand(`foo-bar/baz`); len(got) != 1 {
		t.Errorf("語の途中を入れ替えた: %q", got)
	}
}

// 評価器が読めない修飾子は、評価のたびではなくコンパイルで 1 回だけ落とす。
func TestSigmaUnknownModifier_FailsAtCompileNotPerEvent(t *testing.T) {
	rule := `title: bad
logsource:
  category: process_creation
detection:
  selection:
    CommandLine|nosuchmodifier: 'x'
  condition: selection
level: low`
	r := &DetectionRule{ID: "bad", Name: "bad", Type: "sigma", Content: rule}
	_, err := compileSigmaRule(r, NewRuleEngine().config)
	if err == nil {
		t.Fatal("読めない修飾子がコンパイルを通った（評価のたびにエラーを出すことになる）")
	}
	if !strings.Contains(err.Error(), "nosuchmodifier") {
		t.Errorf("どの修飾子かが分からない: %v", err)
	}
}

// 評価の前に足す合成の欄で、呼び出し元のイベントを書き換えない。
func TestSigmaNull_DoesNotMutateTheCallersEvent(t *testing.T) {
	ev := map[string]interface{}{"image_loaded": `C:\Windows\System32\vssapi.dll`}
	evalCompat(t, vssLoadRule, ev)
	for k := range ev {
		if strings.HasPrefix(k, sigmaNullFieldPrefix) {
			t.Fatalf("呼び出し元のイベントに %q が残った", k)
		}
	}
}

// `Schedule Task Creation From Env Variable …` などの形。`|expand` の無い `%Public%`
// は文字どおりの値（直す前は評価のたびに can't expand %Public% を返していた）。
func TestSigmaPercentValue_IsLiteralWithoutExpand(t *testing.T) {
	rule := `title: pct
logsource:
  category: process_creation
detection:
  selection:
    CommandLine|contains: '%Public%'
  condition: selection
level: low`
	if !evalCompat(t, rule, map[string]interface{}{"commandLine": `schtasks /create /tr %Public%\a.exe`}) {
		t.Error("%Public% を文字どおりに含むコマンドラインで鳴らない")
	}
	if evalCompat(t, rule, map[string]interface{}{"commandLine": `C:\Users\Public\a.exe`}) {
		t.Error("展開した形で鳴った（|expand は付いていない）")
	}
}

// `|windash|all` は、綴りは値ごとに OR、all は元の値のあいだに効く（Codex の指摘、#2415）。
func TestSigmaWindashAll_EachValueAnySpelling(t *testing.T) {
	rule := `title: wa
logsource:
  category: process_creation
detection:
  selection:
    CommandLine|contains|windash|all:
      - '-enc'
      - '-nop'
  condition: selection
level: low`
	for _, cmd := range []string{`powershell.exe -enc payload -nop`, `powershell.exe /enc payload -nop`} {
		if !evalCompat(t, rule, map[string]interface{}{"commandLine": cmd}) {
			t.Errorf("%q で鳴らない（5 つの綴りを全部求めている）", cmd)
		}
	}
	if evalCompat(t, rule, map[string]interface{}{"commandLine": `powershell.exe -enc payload`}) {
		t.Error("-nop が無いのに鳴った（all が効いていない）")
	}
}

// 値が 1 つの `|windash|all` も同じ（Codex の 2 度目の指摘、#2415）。
func TestSigmaWindashAll_SingleValue(t *testing.T) {
	rule := `title: wa1
logsource:
  category: process_creation
detection:
  selection:
    CommandLine|contains|windash|all:
      - '-enc'
  condition: selection
level: low`
	if !evalCompat(t, rule, map[string]interface{}{"commandLine": `powershell.exe -enc payload`}) {
		t.Error("値が 1 つの windash|all で、普通のコマンドラインが鳴らない")
	}
}

// 旗の位置ごとに独立に展開する（"-" と "/" が混ざった値の元の綴りを落とさない。#2431）。
func TestWindashExpand_MixedFlagsKeepOriginal(t *testing.T) {
	got := windashExpand("/c powershell -enc")
	if len(got) != 25 {
		t.Fatalf("旗 2 つなら 25 通り: %d", len(got))
	}
	has := map[string]bool{}
	for _, g := range got {
		has[g] = true
	}
	for _, want := range []string{"/c powershell -enc", "-c powershell /enc", "/c powershell /enc"} {
		if !has[want] {
			t.Errorf("%q が無い", want)
		}
	}
	// 旗が多すぎる値は、元の値と揃えた 5 通りだけ。
	if got := windashExpand("-a -b -c -d"); len(got) != 6 || got[0] != "-a -b -c -d" {
		t.Errorf("旗 4 つの展開: %q", got)
	}
}
