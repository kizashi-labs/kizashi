package detection

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ★**「退役させた」は「被覆を捨てた」ではない。**
//
// P4-28 で、builtin に影にされたまま有効だった 6 題を寄せた。4 題は
// `enabled=false` にしたが、**そのうち 2 題はルールパック側だけが持っている語が
// あった**ので、先に builtin へ移してから退役させている。移し忘れると、
// 退役はそのまま被覆の削除になる —— しかも**どのゲートも赤くならない**
// （衝突ゲートは「衝突が消えた」として緑になる）。
//
// `db_rule_builtin_port_test.go` が migration 374/377/383/430 の移植に対して
// やっているのと同じことを、2026-11-17 の退役に対してやる。
//
// ★**この検査は「ルールパック側に戻す」判断の入口でもある。** 赤が出たら、
// builtin から語が消えたか、退役の前提が変わったかのどちらかである。
var retiredSelectorsPortedToBuiltin = map[string][]string{
	// ルールパック側だけが sentinel-agent（SentinelOne の Linux サービス名）を
	// 持っていた。`sentinelone` とは別の文字列なので、片方では当たらない。
	"Security Software Discovery (Linux)": {
		"sentinel-agent",
		"falcon-sensor", "crowdstrike", "sentinelone", "carbon-black",
		"cbagent", "osqueryd", "clamscan", "wazuh", "ossec",
	},
	// ルールパック側はグループの列挙も見ていた。builtin は /Users だけだった。
	"macOS Local Account Discovery via dscl": {
		"/Groups", "dscacheutil -q group",
		"/Users", "dscacheutil -q user",
	},
	// こちらは builtin が元から上位互換。退役の前提なので固定しておく
	// （builtin から /change や Register-ScheduledTask が消えたら、
	// ルールパック側を退役させたままにはできない）。
	"Scheduled Task Creation via schtasks": {
		"/create", "/change", "/tr", "Register-ScheduledTask",
	},
	"WMI Event Subscription Registered (ETW)": {
		"WmiBindingEvent", "CommandLineEventConsumer", "ActiveScriptEventConsumer",
	},
}

// ★**コメントを外してから測る。**
//
// 移植した語は、なぜ移したのかをコメントに書く。そのコメントに語そのものが
// 出るので、**セレクタを消してもコメントだけでこのゲートが通ってしまう**
// （実測 2026-11-17: `- sentinel-agent` を消す変異が、コメントに残っていた
// `sentinel-agent` のせいで検査をすり抜けた。測っていたのは「ファイルにこの
// 文字列があるか」で、「規則がこの語を選ぶか」ではなかった）。
//
// [[feedback_my_own_gate_scanned_the_wrong_set]] と同じ型。走査の範囲が
// ゲートの強さを決める。
func withoutYAMLComments(s string) string {
	lines := strings.Split(s, "\n")
	kept := make([]string, 0, len(lines))
	for _, ln := range lines {
		if strings.HasPrefix(strings.TrimSpace(ln), "#") {
			continue
		}
		kept = append(kept, ln)
	}
	return strings.Join(kept, "\n")
}

func builtinYAMLByTitle(t *testing.T) map[string]string {
	t.Helper()
	out := make(map[string]string, len(builtinSigmaRules))
	for _, y := range builtinSigmaRules {
		title := builtinRuleTitle(y)
		if title == "" {
			continue
		}
		out[title] = withoutYAMLComments(y)
	}
	// 「0 件」と「読めていない」を区別する（衝突ゲートと同じ下限の置き方）。
	if len(out) < 300 {
		t.Fatalf("builtin の題名が %d 件しか取れない（実測 313）。"+
			"sigma_builtins.go の形が変わっていないか確かめること", len(out))
	}
	return out
}

// ヘルパー自身を固定する。これが効かないと、上のゲートは**コメントを読んで
// 緑になる**（実際に一度そうなった）。
func TestCommentsAreStrippedBeforeMeasuringTheSelectors(t *testing.T) {
	in := "detection:\n" +
		"  # sentinel-agent is SentinelOne's Linux service name\n" +
		"  selection:\n" +
		"    CommandLine|contains:\n" +
		"      - falcon-sensor\n"
	got := withoutYAMLComments(in)
	if strings.Contains(got, "sentinel-agent") {
		t.Errorf("コメントが残っている:\n%s", got)
	}
	if !strings.Contains(got, "falcon-sensor") {
		t.Errorf("セレクタが消えている:\n%s", got)
	}
	// インデントされたコメントも落ちること（Sigma のコメントは字下げの中にある）。
	if strings.Contains(withoutYAMLComments("    # x\n  - y\n"), "# x") {
		t.Error("字下げされたコメントが落ちていない")
	}
}

func TestRetiredRulepackSelectorsAreCoveredByABuiltin(t *testing.T) {
	byTitle := builtinYAMLByTitle(t)
	for title, terms := range retiredSelectorsPortedToBuiltin {
		yaml, ok := byTitle[title]
		if !ok {
			t.Errorf("builtin に %q が無い。ルールパック側を退役させた前提が崩れている"+
				"（退役を戻すか、builtin を足すか決めること）", title)
			continue
		}
		for _, term := range terms {
			if !strings.Contains(yaml, term) {
				t.Errorf("builtin %q に %q が無い。"+
					"ルールパック側だけが持っていた語で、退役させる前にここへ移したもの。"+
					"消すと退役がそのまま被覆の削除になる（P4-28）", title, term)
			}
		}
	}
}

// ★**Pass-the-Hash の退役は「当たらない」が理由なので、理由そのものを検査する。**
//
// ルールパック側は `EventID: 4624` を選ぶ。4624 は**意図的に露出していない** ——
// `alert_pipeline.go` が「全部開けるとログオンのたびに鳴る形が混ざるので、
// 開けるならアラート量の実測(FP ソーク)が要る」と書いて、4765/4766 だけを
// 許可リストにしてある。だからあの規則は、題名の衝突に関係なく**1 件も当たり得ない**。
//
// 4624 を開ける判断をしたらこの検査が赤くなる。そのとき**ルールパック側の
// Pass-the-Hash を生き返らせるかどうかを決め直すこと**（退役の前提が消えるので、
// 黙って退役のままにしてはいけない）。
func TestThePassTheHashRetirementRestsOnTheUnexposed4624(t *testing.T) {
	if sigmaExposedAuthEventIDs[4624] {
		t.Fatal("EventID 4624 が Sigma へ露出するようになっています。" +
			"ルールパックの Pass-the-Hash（4624 / LogonType 3 / NtLmSsp）は " +
			"これが理由で退役させたので、生き返らせるかを決め直してください（P4-28）。" +
			"決めたらこの検査も書き換えること")
	}
	// 退役させた側の技術は builtin が担当している（道具のコマンド行で見る）。
	yaml, ok := builtinYAMLByTitle(t)["Pass-the-Hash"]
	if !ok {
		t.Fatal("builtin に Pass-the-Hash が無い。T1550.002 の担当が居なくなっている")
	}
	for _, term := range []string{"sekurlsa::pth", "Invoke-SMBExec", "-hashes ", "pth-winexe"} {
		if !strings.Contains(yaml, term) {
			t.Errorf("builtin の Pass-the-Hash に %q が無い", term)
		}
	}
}

// ★**別のテレメトリを見ている規則は、退役ではなく改名で残した。**
//
// builtin の Run キー規則は process_creation（reg.exe / PowerShell の
// コマンド行）しか見ない。**直接のレジストリ書き込みには代わりが無い** ——
// 実測 (2026-11-17、検証 EC2) で registry イベントは 30 日で 37,329 件届いて
// いて、うち 8 件は Run キーへの書き込みだった。builtin はその 8 件を見ていない。
//
// だから ' (DB)' を付けて両方生かした。ここで固定するのは 3 つ:
//
//	有効であること          影のままなら改名した意味が無い
//	renamed_from があること 無いと古い行が有効のまま残って二重に鳴る
//	4 つの Run キーがあること 改名のついでに中身が削れていないこと
func TestTheRegistryRunKeyRuleWasKeptUnderADBTitle(t *testing.T) {
	t.Skip("公開版は rulepacks/core.json を同梱しない（読むルールが無い）")
	type packRule struct {
		Name        string   `json:"name"`
		Type        string   `json:"type"`
		Content     string   `json:"content"`
		Enabled     bool     `json:"enabled"`
		RenamedFrom []string `json:"renamed_from"`
	}
	type pack struct {
		Rules []packRule `json:"rules"`
	}

	const want = "Registry Run Key Persistence (DB)"
	packs, err := filepath.Glob(filepath.Join(repoRootForCategoryTest(t), "rulepacks", "*.json"))
	if err != nil || len(packs) == 0 {
		t.Fatalf("rulepacks/*.json が見つかりません: %v", err)
	}

	var found *packRule
	for _, p := range packs {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		var pk pack
		if err := json.Unmarshal(b, &pk); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		for i := range pk.Rules {
			if pk.Rules[i].Type == "sigma" && sigmaTitleOf(pk.Rules[i].Content) == want {
				found = &pk.Rules[i]
			}
		}
	}
	if found == nil {
		t.Fatalf("ルールパックに %q が無い。builtin は直接のレジストリ書き込みを"+
			"見ないので、消すと Run キーの持続化は process_creation 経由だけになる（P4-28）", want)
	}
	if !found.Enabled {
		t.Error("(DB) へ改名したのに enabled=false。影にされていたのを直した意味が無い")
	}
	if len(found.RenamedFrom) == 0 {
		t.Error("renamed_from が無い。`renamePackRule` が古い行を引き継げないので、" +
			"旧名の行が有効のまま残って二重に鳴る（rules_pack.go のコメント）")
	} else {
		var ok bool
		for _, prev := range found.RenamedFrom {
			if prev == "Registry Run Key Persistence" {
				ok = true
			}
		}
		if !ok {
			t.Errorf("renamed_from = %v に旧名 Registry Run Key Persistence が無い", found.RenamedFrom)
		}
	}
	// registry_set 側の肝。改名のついでに削れていないこと。
	for _, term := range []string{
		"registry_set",
		`CurrentVersion\Run`,
		`CurrentVersion\RunOnce`,
		"filter_legit",
	} {
		if !strings.Contains(found.Content, term) {
			t.Errorf("%q に %q が無い", want, term)
		}
	}
}
