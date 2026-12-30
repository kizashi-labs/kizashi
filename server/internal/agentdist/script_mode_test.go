package agentdist

import (
	"os/exec"
	"strings"
	"testing"
)

// shebang を持つスクリプトは、リポジトリ上で実行可能であること。
//
// **`deploy.sh` は git 上で 100644 でした。** クローンした直後に `./deploy.sh` は
// Permission denied で、毎回 `chmod +x` を挟む必要がありました。実際この検証環境でも
//
//	nohup: failed to run command './deploy.sh': Permission denied
//
// が出ています（2026-08-31）。作業ツリーで chmod しても git のモードは変わらないので、
// **直したつもりが次のクローンで元に戻ります。**
//
// Windows のチェックアウトでは作業ツリーのパーミッションが当てにならないため、
// ファイルシステムではなく **git のインデックスのモード**を見ます。
func TestShellScriptsAreExecutableInGit(t *testing.T) {
	// **リポジトリのルートで走らせます。** 最初これを `server/` から実行して
	// いたため、pathspec `*.sh` が server/ 配下しか見ず、**1 本も走査しないまま
	// 緑になっていました**（deploy.sh を 100644 に戻す変異でも落ちませんでした）。
	rootOut, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Skipf("git リポジトリではありません: %v", err)
	}
	root := strings.TrimSpace(string(rootOut))

	out, err := exec.Command("git", "-C", root, "ls-files", "-s", "--", "*.sh").Output()
	if err != nil {
		t.Skipf("git ls-files を実行できません: %v", err)
	}

	var bad []string
	checked := 0
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line == "" {
			continue
		}
		// "<mode> <sha> <stage>\t<path>"
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		mode := fields[0]
		path := line[strings.Index(line, "\t")+1:]
		checked++

		// shebang を持つものだけが対象です（source される断片は実行可能でなくてよい）。
		head, err := exec.Command("git", "-C", root, "show", ":"+path).Output()
		if err != nil || !strings.HasPrefix(string(head), "#!") {
			continue
		}
		if mode != "100755" {
			bad = append(bad, path+" ("+mode+")")
		}
	}

	// **1 つも見ていないなら緑ではありません。**
	// **少数しか拾えないなら走査が届いていません。** ルート以外で走らせると
	// 0 本のまま緑になります。実際にそれで一度騙されました。
	if checked < 10 {
		t.Fatalf(".sh を %d 本しか拾えませんでした（root=%s）。走査が届いていません", checked, root)
	}
	if len(bad) > 0 {
		t.Errorf("shebang を持つのに実行可能でないスクリプトが %d 本あります:\n  %s\n"+
			"  **作業ツリーで chmod しても git のモードは変わりません** ——\n"+
			"  `git update-index --chmod=+x <path>` で直してください\n"+
			"  （deploy.sh がこれで、クローンのたびに Permission denied でした）",
			len(bad), strings.Join(bad, "\n  "))
	}
}
