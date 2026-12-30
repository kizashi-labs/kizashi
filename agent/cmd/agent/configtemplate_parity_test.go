package main

import (
	"os"
	"regexp"
	"sort"
	"testing"
)

// **雛形の主張を留めます。**
//
// configTemplate にはこう書いてあります:
//
//	It mirrors what deploy/install/install.sh writes, so a host configured
//	by the package and one configured by the script are indistinguishable.
//
// **実測 (2026-10-07) では主張が崩れていました。** install.sh は `[quarantine]` を
// 書き、雛形は書きませんでした。その結果、MSI（wxs が -write-config を実行）と
// macOS pkg で入れた端末は、退避先も隔離先もファイルシステム直下に
// なっていました。**configTemplate に触れるテストは 1 件もありませんでした。**
//
// 値までは比べません（install.sh は shell 変数を埋め、雛形は Go の書式を
// 使う）。**節の集合だけを見ます** —— 今回の不具合は節ごと無かったので、
// これで捕まえられます。
func TestConfigTemplateHasEveryTomlSectionInstallShWrites(t *testing.T) {
	shell, err := os.ReadFile("../../../deploy/install/install.sh")
	if err != nil {
		t.Fatalf("install.sh を読めません: %v", err)
	}

	sec := regexp.MustCompile(`(?m)^\[([a-z_]+)\]`)
	collect := func(b []byte) []string {
		seen := map[string]bool{}
		for _, m := range sec.FindAllStringSubmatch(string(b), -1) {
			seen[m[1]] = true
		}
		out := make([]string, 0, len(seen))
		for k := range seen {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}

	want := collect(shell)
	if len(want) == 0 {
		t.Fatal("install.sh から TOML の節を 1 つも拾えませんでした。**走査が空を掘んでいます**")
	}
	got := map[string]bool{}
	for _, s := range collect([]byte(configTemplate)) {
		got[s] = true
	}

	var missing []string
	for _, s := range want {
		if !got[s] {
			missing = append(missing, s)
		}
	}
	if len(missing) > 0 {
		t.Fatalf("configTemplate に無い節があります: %v "+
			"**雛形は install.sh と同じものを書くと名乗っています。** "+
			"この経路は MSI と macOS pkg が使います", missing)
	}
}
