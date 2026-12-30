package detection

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRulepackIMDSRuleRequiresAFetchTool は **出荷する rulepack の中身**を
// 実際に評価して、「アドレスを口にしただけ」で鳴らないことを確かめる。
//
// なぜ builtin 側の検査と別に要るのか: 同じ検知は **2 つの経路**にある。
//
//	builtin (sigma_builtins.go)      → server-api が評価
//	rulepacks/*.json → rules テーブル → server-detect と server-api が評価
//
// 片方を直しても、もう片方は別の一致論理で鳴り続ける。実際 2026-09-08 の
// 実測では、同じ 1 イベントに対して両方が別の題で鳴っていた:
//
//	[Sigma] Cloud Instance Metadata Service Access        (builtin, sev8)
//	[Sigma] Cloud Instance Metadata Service Access (DB)   (rulepack, sev7)
//
// そして **DB 側は取得ツールの条件を持っていなかった**ので、
// `psql -c "... LIKE '%169.254.169.254%'"` のような**調査クエリ自身**が
// sev7 を作っていた（08:15 と 08:24 に実物が 2 件）。IMDS のアラートを
// 調べる作業が新しい IMDS アラートを生む状態だった。
func TestRulepackIMDSRuleRequiresAFetchTool(t *testing.T) {
	const ruleName = "Cloud Instance Metadata Service Access (DB)"

	content := rulepackRuleContent(t, ruleName)
	ev := NewSigmaEvaluator()
	if err := ev.LoadRule(content); err != nil {
		t.Fatalf("%s の読み込みに失敗: %v", ruleName, err)
	}
	if ev.RuleCount() != 1 {
		t.Fatalf("読み込めた規則が %d 件。評価できていない", ev.RuleCount())
	}

	firesWith := func(image, cmd string, ancestry []string) bool {
		event := map[string]interface{}{
			"type":         "process",
			"image_path":   image,
			"command_line": cmd,
		}
		if len(ancestry) > 0 {
			event["ancestry"] = strings.Join(ancestry, " ")
			event["ancestor_images"] = ancestry
		}
		addPipelineSigmaAliases(event)
		return len(ev.EvaluateEvent(event)) > 0
	}
	fires := func(image, cmd string) bool { return firesWith(image, cmd, nil) }

	// 鳴るべきもの: 実際に IMDS を叩く取得ツール。
	for _, tc := range []struct{ image, cmd string }{
		{"/usr/bin/curl", "curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/role"},
		{"/usr/bin/wget", "wget -qO- http://169.254.169.254/latest/meta-data/"},
		{"/usr/bin/python3", `python3 -c "import urllib.request;urllib.request.urlopen('http://169.254.169.254/latest/meta-data/')"`},
	} {
		if !fires(tc.image, tc.cmd) {
			t.Errorf("%s: 鳴るべき実行で鳴らない: %s", ruleName, tc.cmd)
		}
	}

	// 鳴ってはいけないもの: アドレスを引数や SQL に含むだけの実行。
	for _, tc := range []struct{ image, cmd string }{
		{"/usr/bin/psql", `psql -c "SELECT * FROM events WHERE command_line LIKE '%169.254.169.254%'"`},
		{"/usr/bin/grep", "grep -rn 169.254.169.254/latest/meta-data /var/log"},
		{"/usr/bin/docker", `docker exec db psql -c "SELECT 1 WHERE cmd LIKE '%/latest/meta-data%'"`},
		{"/bin/sh", `/bin/sh -c curl -m 10 -f -s http://169.254.169.254/latest/meta-data/iam/security-credentials`},
	} {
		if fires(tc.image, tc.cmd) {
			t.Errorf("%s: アドレスを含むだけの実行で鳴っている: %s", ruleName, tc.cmd)
		}
	}

	// 系統による除外。**深さ 1 の親では区別できない** —— SSM の IMDS
	// アクセスは curl の 3 段上にしか SSM が出てこない。
	const imds = "curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials"
	if firesWith("/usr/bin/curl", imds,
		[]string{"/bin/sh", "/usr/bin/python3", "/var/lib/amazon/ssm/i-0582/document/orchestration/247a/PatchLinux/_script.sh"}) {
		t.Errorf("%s: SSM の系統でも鳴っています。除外が効いていません", ruleName)
	}
	// 除外が広すぎないこと。
	if !firesWith("/usr/bin/curl", imds, []string{"/bin/bash", "/usr/sbin/nginx"}) {
		t.Errorf("%s: 無関係な系統で鳴らなくなりました", ruleName)
	}
	// 系統を載せない古いエージェントからのイベントは、これまでどおり鳴る。
	if !fires("/usr/bin/curl", imds) {
		t.Errorf("%s: 系統の無いイベントで鳴らなくなりました", ruleName)
	}
}

// rulepackRuleContent は出荷する rulepacks から 1 規則の YAML を取り出す。
func rulepackRuleContent(t *testing.T, name string) string {
	t.Helper()
	packs, err := filepath.Glob(filepath.Join(repoRootForCategoryTest(t), "rulepacks", "*.json"))
	if err != nil || len(packs) == 0 {
		t.Fatalf("rulepacks/*.json が見つかりません: %v", err)
	}
	type pack struct {
		Rules []struct {
			Name    string `json:"name"`
			Content string `json:"content"`
		} `json:"rules"`
	}
	for _, p := range packs {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		var pk pack
		if err := json.Unmarshal(b, &pk); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		for _, r := range pk.Rules {
			if r.Name == name && strings.TrimSpace(r.Content) != "" {
				return r.Content
			}
		}
	}
	// **「違反 0 件」と「対象が居ない」は同じ形をしている。**
	t.Fatalf("rulepacks に %q が無い。改名されたならこの検査も一緒に直すこと", name)
	return ""
}
