package envcheck

// **サーバが読まない ENROLLMENT_TOKEN を、セットアップが作って案内しない。**
//
// deploy/scripts/server-setup.sh と Ansible の edr_server ロールは、乱数で
// ENROLLMENT_TOKEN を作って .env に書き、「このトークンで端末を入れて
// ください」と表示していた。サーバはこの環境変数をどこからも読まない。
// 登録で照合するのは、管理画面で発行するトークン（migration 521）と、
// 移行期間用の settings.enrollment_token（新規の DB では空）だけなので、
// 表示どおりに入れた端末は登録に失敗した。
//
// サーバが将来この変数を読むようになったら（"ENROLLMENT_TOKEN" を参照する
// 非テストの .go が現れたら）、この検査は何も求めない。

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// serverEnvWriters — サーバの .env を作る・例示するファイル。
var serverEnvWriters = []string{
	"deploy/scripts/server-setup.sh",
	"deploy/.env.prod.example",
}

// コメント行は除く（経緯を書いた行まで落とさない）。
var enrollmentEnvLine = regexp.MustCompile(`(?m)^[ \t]*(export[ \t]+)?ENROLLMENT_TOKEN[ \t]*=`)

func TestServerEnvDoesNotDefineAnEnrollmentTokenTheServerNeverReads(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("作業ディレクトリの取得に失敗: %v", err)
	}
	root := filepath.Clean(filepath.Join(wd, "..", "..", ".."))

	read, scanned := serverReadsEnv(t, filepath.Join(root, "server"), "ENROLLMENT_TOKEN")
	if scanned < 100 {
		// **負の対照。** 走査が壊れて 0 本になると「読んでいない」と誤って言い切る。
		t.Fatalf("server/ の .go を %d 本しか読めていません。走査が壊れています", scanned)
	}
	if read {
		t.Skip("サーバが ENROLLMENT_TOKEN を読むようになったので、この検査は不要です")
	}

	// 公開版（Kizashi）の切り出しは、2 つとも落とす（商用の配備。
	// scripts/public-snapshot/EXCLUDE.txt）。公開版で「読めません」と止まると、
	// この検査はそこで何も見ずに終わる（2026-12-10 に切り出しを再現して確かめた）。
	exported := exportedTree(t, root)
	for _, rel := range serverEnvWriters {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil && exported && os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatalf("%s を読めません: %v", rel, err)
		}
		if loc := enrollmentEnvLine.FindIndex(b); loc != nil {
			line := strings.Count(string(b[:loc[0]]), "\n") + 1
			t.Errorf("%s:%d が ENROLLMENT_TOKEN を定義しています。サーバはこの環境変数を読まないので、"+
				"これを端末に配ると登録に失敗します。登録トークンは管理画面の /admin/installer で発行してください"+
				"（docs/ops/登録トークンの発行と共通トークンの停止.md）", rel, line)
		}
	}
}

// serverReadsEnv は server/ の非テスト .go に `"<name>"` が現れるかを返す。
func serverReadsEnv(t *testing.T, dir, name string) (found bool, scanned int) {
	t.Helper()
	needle := `"` + name + `"`
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(p) // #nosec G304 -- リポジトリ内の走査
		if err != nil {
			return err
		}
		scanned++
		if strings.Contains(string(b), needle) {
			found = true
		}
		return nil
	})
	if err != nil {
		t.Fatalf("%s の走査に失敗: %v", dir, err)
	}
	return found, scanned
}
