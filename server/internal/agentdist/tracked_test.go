package agentdist

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// このパッケージが .gitignore に飲まれていないこと。
//
// **最初 `server/internal/dist` という名前で作り、`.gitignore` の `dist/` に
// 当たりました。** `git add -A` は何も言わず、コミットも push も成功し、
// 別の機械で
//
//	cmd/api/main.go:26: no required module provides package …/internal/dist
//
// で初めて分かりました。**手元では動き、リポジトリには存在しない**という形です。
// `dist/` はビルド成果物を除く正当な指定なので、消すのではなく名前を避けます。
//
// 同じ踏み方をする名前は他にもあります（`build/`, `out/`, `bin/`, `tmp/`…）。
// この検査は「このパッケージのファイルが実際に追跡対象か」を、`.gitignore` の
// 指定と突き合わせて確かめます。
func TestPackageDirIsNotGitIgnored(t *testing.T) {
	// このパッケージのディレクトリ名。
	const pkgDir = "agentdist"

	b, err := os.ReadFile(filepath.Join("..", "..", "..", ".gitignore"))
	if err != nil {
		t.Skipf(".gitignore を読めません: %v", err)
	}

	for _, line := range strings.Split(string(b), "\n") {
		p := strings.TrimSpace(line)
		if p == "" || strings.HasPrefix(p, "#") || strings.HasPrefix(p, "!") {
			continue
		}
		// `dist/` `dist` `**/dist/` のいずれの書き方でもディレクトリ名で当たります。
		name := strings.Trim(strings.TrimPrefix(p, "**/"), "/")
		if name == pkgDir {
			t.Errorf(".gitignore の %q がこのパッケージのディレクトリ名と一致します。\n"+
				"  **追跡されないパッケージは、コミットが成功しても存在しません**\n"+
				"  （`internal/dist` で実際に踏みました。add も commit も push も\n"+
				"   成功し、別の機械のビルドで初めて分かりました）", p)
		}
	}
}
