package envcheck

// 同じ版番号の一式を 2 つのセッションが組んだとき、互いを消さないか・別の中身を
// 配らないか（scripts/release/prepare-remote.sh と publish-remote.sh）。
//
// **実測 (2026-11-20)**: 1.4.50 を 2 セッションが別々の SHA から組み、先に
// publish した方（#2041 が入っていない）が配られた。prepare は ~/prep-<版> を
// rm -rf していたので互いの一式を消し得て、publish は同じ版番号の別の中身を
// 止めなかった。CLAUDE.md「同じ版番号を 2 つのセッションが別々に組める」。
//
// ここは `scripts/tests/release-same-version-guard.sh` を走らせる薄い包み。使い捨ての
// HOME と使い捨ての origin を建て、docker は偽物に差し替えるので、本物の検証 EC2 にも
// 手元のリポジトリにも触らない。

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestReleaseSameVersionIsNeitherOverwrittenNorRepublished(t *testing.T) {
	root := repoRootForDSNScan(t)
	script := filepath.Join(root, "scripts", "tests", "release-same-version-guard.sh")

	bash, err := exec.LookPath("bash")
	if err != nil {
		// **「bash が無い」を「意図どおり」と読まないこと。**
		t.Skipf("bash がありません（%v）。この検査は走っていません —— CI の "+
			"Server Tests (Go) では走ります", err)
	}
	for _, tool := range []string{"git", "base64", "mktemp", "cmp", "sha256sum"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s がありません（%v）。この検査は走っていません", tool, err)
		}
	}

	out, err := exec.Command(bash, script).CombinedOutput()
	text := string(out)
	if err != nil {
		t.Errorf("同じ版番号の組み立て・配布を守る検査が落ちました（%v）。\n"+
			"**別の組み立てを消さない**か**同じ版番号の別の中身を配らない**が"+
			"壊れています。\n%s", err, text)
		return
	}
	// 0 件でも緑に見える形を塞ぐ（走っていないのに通ったと読まない）。
	if !strings.Contains(text, "34 件すべて意図どおりです") {
		t.Errorf("検査が 34 件を走り切っていません。**0 件は緑ではありません**:\n%s", text)
	}
}
