package store

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Node のバージョンも 2 か所で決まり、片方だけ動くと **CI は緑のまま、出荷される
// イメージだけが別の版になる**。Go 側と同じ構造の問題である
// （[[go_toolchain_pin_test.go]] の node 版）。
//
//	.github/workflows/*.yml の `node-version:` → CI が lint / 型検査 / build に使う
//	frontend/Dockerfile の `FROM node:`        → 実際に配布されるイメージを作る
//
// 2026-09-04、dependabot が `frontend/Dockerfile` だけを node 24 → 26 に上げる PR
// (#54) を出した。**Go と違って整合を見る検査が無かったので、これはマージしても
// CI が緑のまま通る。** 通った先にあるのは「CI は node 24 で検証し、本番イメージ
// だけ node 26 で動く」という、誰も検証していない組み合わせである。
//
// 直し忘れではなく 2 か所ある構造の問題なので、ずれたら落ちるようにする。
//
// ★ そして「揃えて上げてみる」を実際にやったら、node 26 は使えないと分かった。
//
// 7 か所すべてを 26 にして CI を回したところ、`Frontend Build` の vitest が
// 40 本落ちた:
//
//	ExperimentalWarning: localStorage is not available because
//	--localstorage-file was not provided.
//
//	tests/lib/useAuth.test.ts            12 tests | 12 failed
//	tests/lib/useWebSocket.test.ts       15 tests | 15 failed
//	tests/components/CloudAlertToast.tsx 13 tests | 13 failed
//
// node 26 が組み込みの `localStorage` を持つようになり、jsdom のものと衝突する。
// **このアプリは JWT を localStorage に置く設計**（`edr_token`）なので、影響は
// 認証まわり全体に及ぶ。node は 24 に据え置く。
//
// **#54 を単体でマージしていたら、CI は緑のまま本番イメージだけ node 26 で
// 動いていた。** 揃えたから壊れることが分かった —— このゲートが守りたいのは
// まさにその「揃っていないと、壊れていることが見えない」状態である。
var (
	nodeVersionRe = regexp.MustCompile(`node-version:\s*"?(\d+)"?`)
	nodeImageRe   = regexp.MustCompile(`FROM node:(\d+)-`)
)

// ゲート自身が、実際の書式を読み取れること。
//
// **一致を報告するテストは、そもそも読めていない場合も同じ結果を出す。**
// 両方の書式を食わせて、きちんと値を取り出せることを先に確かめる。
func TestNodePinPatternsReadTheRealFormats(t *testing.T) {
	if m := nodeVersionRe.FindStringSubmatch(`          node-version: "26"`); m == nil || m[1] != "26" {
		t.Errorf("node-version を読み取れない: %v", m)
	}
	if m := nodeVersionRe.FindStringSubmatch(`      node-version: 26`); m == nil || m[1] != "26" {
		t.Errorf("引用符なしの node-version を読み取れない: %v", m)
	}
	if m := nodeImageRe.FindStringSubmatch(`FROM node:26-alpine AS deps`); m == nil || m[1] != "26" {
		t.Errorf("FROM node: を読み取れない: %v", m)
	}
	// 実在したずれ（Dockerfile だけ 26、CI は 24）を検出できること。
	if nodeImageRe.FindStringSubmatch(`FROM node:26-alpine`)[1] ==
		nodeVersionRe.FindStringSubmatch(`node-version: "24"`)[1] {
		t.Error("ずれているのに同じ値として読めている")
	}
}

func TestNodeVersionIsTheSameEverywhere(t *testing.T) {
	root := repoRoot()

	// 版を宣言している箇所を**走査して集める**。決め打ちの一覧にすると、
	// 次に増えたワークフローを丸ごと見落とす。
	found := map[string][]string{} // 版 → それを宣言している場所

	wfDir := filepath.Join(root, ".github", "workflows")
	entries, err := os.ReadDir(wfDir)
	if err != nil {
		t.Fatalf("ワークフローを読めません: %v", err)
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".yml") && !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(wfDir, e.Name()))
		if err != nil {
			t.Fatalf("%s を読めません: %v", e.Name(), err)
		}
		for _, m := range nodeVersionRe.FindAllStringSubmatch(string(b), -1) {
			found[m[1]] = append(found[m[1]], ".github/workflows/"+e.Name())
		}
	}

	dockerfile := filepath.Join(root, "frontend", "Dockerfile")
	b, err := os.ReadFile(dockerfile)
	if err != nil {
		t.Fatalf("frontend/Dockerfile を読めません: %v", err)
	}
	for _, m := range nodeImageRe.FindAllStringSubmatch(string(b), -1) {
		found[m[1]] = append(found[m[1]], "frontend/Dockerfile")
	}

	// **走査が届いているかの負の対照。** 0 件は「揃っている」ではなく、
	// ほぼ確実に「どこも読めていない」。
	if len(found) == 0 {
		t.Fatal("node の版を宣言している箇所が 1 つも見つかりませんでした。" +
			"**揃ったのではなく、走査が壊れています**")
	}

	if len(found) > 1 {
		versions := make([]string, 0, len(found))
		for v := range found {
			versions = append(versions, v)
		}
		sort.Strings(versions)

		var b strings.Builder
		for _, v := range versions {
			places := found[v]
			sort.Strings(places)
			b.WriteString("\n  node " + v + ": " + strings.Join(dedupeStrings(places), ", "))
		}
		t.Fatalf("node の版が揃っていません。**CI が検証する版と、出荷される"+
			"イメージの版が違います。**%s", b.String())
	}
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
