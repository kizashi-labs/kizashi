package detection

import (
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// ★**抑制が読む綴りと、親と認める綴りが、別々に手書きされていた。**
//
// `parent_resolver.hasParent` は `parent_image` を親として認めるので、
// その欄を持つ事象にはサーバ側の推定（`parent_process`）を入れない ——
// 端末の上で生きている親を見た答えのほうが良いから、で正しい。ところが
// `SuppressionContextFrom` の一覧に `parent_image` が無かったので、
// **`ParentProcess` の抑制条件は、エージェントが親を解決した事象では
// 一度も当たらなかった。**
//
// `strings.HasSuffix("", …)` は常に false なので、**条件が「無い」のと
// 区別がつかない**。運用者から見れば「抑制を書いたのに止まらない」で、
// 原因は語彙の不一致だった（旧 2 系統の抑制 UI と同じ型）。
//
// 実測 (2026-11-19、検証 EC2、直近 2 日の Windows の process イベント):
//
//	10,219 件のうち 5,108 件が parent_image（フルパス）を持つ
//	parent_process は 0 件
//
// この検査は**一覧どうしを突き合わせる**。片方だけ増えると落ちる。
func TestSuppressionReadsEveryParentSpellingTheResolverAccepts(t *testing.T) {
	// `hasParent` が親と認める綴りのうち、**パスを持ち得るもの**は
	// すべて抑制側でも読めること。`parent_name` は名前だけなので対象外
	// （parentPathSpellings の注記を参照）。
	resolverAccepts := []string{
		"parent_image", "parent_name",
		"parent_process", "parentImagePath", "parent_image_path", "ParentImage",
	}
	for _, k := range resolverAccepts {
		if k == "parent_name" {
			continue // 名前だけ。後方一致で広がるので意図的に読まない
		}
		found := false
		for _, s := range parentPathSpellings {
			if s == k {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("parent_resolver.hasParent は %q を親として認めるのに、"+
				"抑制の parentPathSpellings に無い。"+
				"その綴りを持つ事象では ParentProcess の条件が黙って当たらない", k)
		}
	}

	// ★**`hasParent` の側が減っていないことも見る。** この検査の上の一覧は
	// 写しなので、本体が変わったら写しも変える必要がある。本体の綴りが
	// 1 つでも欠けたら、ここで気づけるようにする。
	// 注記では満たされない形で読む（素の全文 Contains は P4-22 の上限に当たる）。
	code, err := srcscan.ReadCode("parent_resolver.go")
	if err != nil {
		t.Fatalf("parent_resolver.go: %v", err)
	}
	for _, k := range resolverAccepts {
		if !strings.Contains(code, `"`+k+`"`) {
			t.Errorf("parent_resolver.go に %q が無い。この検査の写しが古い。"+
				"両方を見直すこと", k)
		}
	}
}

// ★**実機の値で測る。** 作った文字列で通しても、現場の形とずれていれば
// 意味がない（この repo の戒め: 試験には実イベントを写す）。
//
// 下の 2 つは 2026-11-19 に検証 EC2 の `events` から読んだ実際の値。
func TestParentProcessSuppressionMatchesRealAgentResolvedParents(t *testing.T) {
	cases := []struct {
		name  string
		flat  map[string]interface{}
		cond  string
		match bool
	}{
		{
			// 実測: Windows の SSM RunCommand が起こす PowerShell。
			name: "Windows・エージェントが解決した親（parent_image）",
			flat: map[string]interface{}{
				"parent_image": `C:\Program Files\Amazon\SSM\ssm-document-worker.exe`,
				"parent_name":  "ssm-document-worker.exe",
				"command_line": `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe ` +
					`-InputFormat None -Noninteractive -NoProfile -ExecutionPolicy unrestricted -f C:\ProgramData\x.ps1`,
			},
			cond:  `\Amazon\SSM\ssm-document-worker.exe`,
			match: true,
		},
		{
			name: "Linux・エージェントが解決した親（parent_image）",
			flat: map[string]interface{}{
				"parent_image": "/usr/bin/bash",
				"parent_name":  "bash",
				"command_line": "docker ps -q",
			},
			cond:  "/usr/bin/bash",
			match: true,
		},
		{
			// サーバ側の推定しか無い場合。直す前から効いていた経路。
			name: "サーバ側が推定した親（parent_process）",
			flat: map[string]interface{}{
				"parent_process": `C:\Windows\System32\services.exe`,
				"command_line":   "x",
			},
			cond:  `\services.exe`,
			match: true,
		},
		{
			// ★**両方あるときは、エージェントの答えを採ること。**
			//
			// `hasParent` が `parent_image` を認める理由は「端末の上で生きて
			// いる親を見た答えのほうが、サーバ側のキャッシュの再構成より
			// 良い」から。両方が入った事象で**サーバ側の推定を先に読むと、
			// 運用者が端末で見たパスで書いた条件が当たらない。**
			// `parentPathSpellings` の順序はここで効く。
			name: "両方ある場合はエージェント側（parent_image）が勝つ",
			flat: map[string]interface{}{
				"parent_image":   `C:\Program Files\Amazon\SSM\ssm-document-worker.exe`,
				"parent_process": `C:\Windows\System32\services.exe`,
				"command_line":   "x",
			},
			cond:  `\Amazon\SSM\ssm-document-worker.exe`,
			match: true,
		},
		{
			// 同じ事象で、サーバ側の推定のほうでは当たらないこと
			// （順序が逆だと、こちらが当たってしまう）。
			name: "両方ある場合にサーバ側の推定では当たらない",
			flat: map[string]interface{}{
				"parent_image":   `C:\Program Files\Amazon\SSM\ssm-document-worker.exe`,
				"parent_process": `C:\Windows\System32\services.exe`,
				"command_line":   "x",
			},
			cond:  `\services.exe`,
			match: false,
		},
		{
			// ★**名前だけでは当たらないこと。** パスを要求するのが
			// 広げすぎないための線（parentPathSpellings の注記）。
			name: "名前だけ（parent_name）では当たらない",
			flat: map[string]interface{}{
				"parent_name":  "ssm-document-worker.exe",
				"command_line": "x",
			},
			cond:  "ssm-document-worker.exe",
			match: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sctx := SuppressionContextFrom(tc.flat)
			got := sctx.ParentImage != "" &&
				strings.HasSuffix(strings.ToLower(sctx.ParentImage), strings.ToLower(tc.cond))
			if got != tc.match {
				t.Errorf("ParentProcess=%q が %v（want %v）。読めた親 = %q。"+
					"当たらないと、運用者は「抑制を書いたのに止まらない」を見る",
					tc.cond, got, tc.match, sctx.ParentImage)
			}
		})
	}
}
