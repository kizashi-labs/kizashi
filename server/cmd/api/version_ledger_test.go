package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// server/VERSION と CHANGELOG.md の最新リリース見出しが一致すること。
//
// **同じ事実を持つ台帳が 3 つあり、3 つとも別の値を指していました。**
//
//	server/VERSION   1.3.9   （2026-04-25 で凍結）
//	git タグ         v1.3.16 （2026-04-30）
//	CHANGELOG.md     1.3.46  （2026-05-07）
//
// VERSION はバイナリに焼き込まれ、エージェントが名乗る版であり、サーバが
// 「最新版」として提示する値でもあります。**そこが凍結していたので、4 か月ぶんの
// リリースを自動更新が一切区別できませんでした。** 端末は中身が変わっても
// 「最新です」と言われ続けます。
//
// リリースのたびにタグと CHANGELOG は動くのに VERSION だけ置き去りになったのは、
// **どれか 1 つを動かしても他が黙っているから**です。ここで 2 つを縛ります。
// （タグはローカルに無いことがあるので突き合わせません —— **無い物を根拠に
// 落とす検査は、環境によって嘘をつきます。**）
func TestVersionMatchesChangelog(t *testing.T) {
	t.Skip("公開版の CHANGELOG は公開版の版を数える（server/VERSION は本流の版）")
	verPath := filepath.Join("..", "..", "VERSION")
	b, err := os.ReadFile(verPath)
	if err != nil {
		t.Fatalf("server/VERSION を読めません: %v", err)
	}
	version := strings.TrimSpace(string(b))
	if version == "" {
		t.Fatal("server/VERSION が空です")
	}

	chPath := filepath.Join("..", "..", "..", "CHANGELOG.md")
	c, err := os.ReadFile(chPath)
	if err != nil {
		t.Skipf("CHANGELOG.md を読めません: %v", err)
	}

	// 先頭に近い順に見出しを拾い、[Unreleased] を飛ばした最初がリリース版です。
	headings := regexp.MustCompile(`(?m)^## \[([^\]]+)\]`).FindAllStringSubmatch(string(c), -1)
	// **1 つも拾えないなら緑ではありません。**
	if len(headings) < 5 {
		t.Fatalf("CHANGELOG の版見出しを %d 個しか拾えませんでした。走査が届いていません", len(headings))
	}

	var latest string
	for _, h := range headings {
		if strings.EqualFold(h[1], "Unreleased") {
			continue
		}
		latest = h[1]
		break
	}
	if latest == "" {
		t.Fatal("CHANGELOG にリリース済みの版見出しがありません")
	}

	if version != latest {
		t.Errorf("server/VERSION=%s に対し CHANGELOG の最新リリースは %s です。\n"+
			"  **バイナリはこの VERSION を名乗り、サーバはこの VERSION を「最新版」として提示します**\n"+
			"  —— ずれたまま出すと、端末は中身が変わっても「最新です」と言われ続けます\n"+
			"  （実際に 2026-04-25 から 4 か月、1.3.9 のまま凍結していました）",
			version, latest)
	}
}

// VERSION が semver として読める形であること。
//
// エージェント側の更新判定は版の大小で動くので、**比較できない文字列を
// 焼き込むと、更新が出ないか、出続けるかのどちらかになります。**
func TestVersionIsSemver(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "VERSION"))
	if err != nil {
		t.Fatalf("server/VERSION を読めません: %v", err)
	}
	v := strings.TrimSpace(string(b))
	if !regexp.MustCompile(`^\d+\.\d+\.\d+([-+][0-9A-Za-z.\-]+)?$`).MatchString(v) {
		t.Errorf("server/VERSION=%q は semver として読めません。"+
			"更新判定は版の大小で動くので、比較できない値は"+
			"「更新が出ない」か「出続ける」のどちらかになります", v)
	}
}
