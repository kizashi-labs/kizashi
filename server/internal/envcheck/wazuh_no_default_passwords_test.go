package envcheck

// **Wazuh の compose に、パスワードの値を直に書かない。**
//
// 以前は wazuh/docker-compose.wazuh.yml に、Wazuh の配布物の既定値（indexer の
// admin・kibanaserver、管理 API の wazuh-wui）がそのまま書かれていた。どれも
// Wazuh の文書に載っている公開の値で、そのまま上げれば誰でも知っている資格情報で
// indexer・管理 API・dashboard に入れる。
//
// パスワードは `${VAR:?…}` で .env から必須として受ける。未設定なら compose が
// 起動前に止まる（`${VAR:-既定}` の形も既定値を書くのと同じなので通さない）。

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// `- NAME=value` と `NAME: value` の両方を拾う。
var composeEnvLine = regexp.MustCompile(`^\s*(?:-\s*)?["']?([A-Za-z_][A-Za-z0-9_]*)\s*[=:]\s*(.*?)["']?\s*$`)

// 値がまるごと「必須の変数」1 つであること。
var requiredVarOnly = regexp.MustCompile(`^\$\{[A-Za-z_][A-Za-z0-9_]*:\?[^}]*\}$`)

func TestWazuhComposeHasNoDefaultPasswords(t *testing.T) {
	root := repoRoot(t)
	// 公開版（Kizashi）は make-snapshot.sh が wazuh/ を外す（EXCLUDE.txt）。
	// 判定は compose_bind_test と同じ exportedTree で、本流では外さない。
	if exportedTree(t, root) {
		t.Skip("公開版のツリー: wazuh/ は配っていない")
	}
	path := filepath.Join(root, "wazuh", "docker-compose.wazuh.yml")
	b, err := os.ReadFile(path) // #nosec G304 -- リポジトリ内の固定パス
	if err != nil {
		t.Fatal(err)
	}

	checked := 0
	// 注記の行は srcscan で落とす（YAML なので `#` の行だけ。台帳 P4-22）。
	for _, ln := range srcscan.CodeLinesOf(path, b) {
		n, line := ln.No, ln.Text
		m := composeEnvLine.FindStringSubmatch(line)
		if m == nil || !strings.Contains(strings.ToUpper(m[1]), "PASSWORD") {
			continue
		}
		checked++
		if !requiredVarOnly.MatchString(m[2]) {
			t.Errorf("wazuh/docker-compose.wazuh.yml:%d %s の値が「必須の変数」ではありません（%s=${VAR:?理由} の形にする。既定値を書かない）",
				n, m[1], m[1])
		}
	}
	// 読み方が壊れて 1 件も拾えないと、この検査は黙って緑になる。
	if checked < 5 {
		t.Fatalf("PASSWORD の行を %d 件しか拾えていない（manager 2・dashboard 3 の 5 件あるはず）。読み方が compose の書式とずれていないか", checked)
	}
}
