package signkey

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// 署名鍵のファイル名が `.gitignore` に入っていること。
//
// **平文だけ無視していても意味が薄い。** 運用で実際に手元へ置かれるのは
// `openssl pkcs8 -topk8 -scrypt` で作った**暗号化版**です
// （`releasegen --priv priv.enc.pem`、`edr-cli rules publish --priv
// rules-priv.enc.pem`）。2026-10-20 の実測では、平文の 2 つだけが無視され、
// **暗号化版は 2 つとも無視されていませんでした。**
//
// パスフレーズが付いていても、鍵をリポジトリに置いてよい理由にはなりません
// （総当たりはオフラインでできます。台帳 issue_signing_has_no_audit_trail —
// **誰が署名したかを示す痕跡が無い**ので、漏れても気づけません）。
func TestEverySigningKeyFilenameIsGitignored(t *testing.T) {
	root := repoRoot(t)
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatalf("git がありません。**skip しません** —— 鍵の無視は skip で済ませる話ではありません: %v", err)
	}

	// 製品の説明文・ドキュメントが名指ししている鍵のファイル名。
	names := []string{
		"priv.pem",            // licensegen の出力
		"priv.enc.pem",        // releasegen が読む版
		"rules-priv.pem",      // ルールバンドル署名鍵（平文）
		"rules-priv.enc.pem",  // edr-cli rules publish が読む版
		"custom-priv.enc.pem", // 別名で作られた暗号化鍵
	}
	for _, n := range names {
		cmd := exec.Command("git", "check-ignore", "-q", n)
		cmd.Dir = root
		if err := cmd.Run(); err != nil {
			t.Errorf("**%s が .gitignore に入っていません。** 署名鍵が"+
				"コミットできる状態です（パスフレーズ付きでも同じ —— "+
				"総当たりはオフラインでできます）", n)
		}
	}
}

// 秘密鍵が 1 本もコミットされていないこと。
//
// `.gitignore` は**これから**置かれるものにしか効きません。既に入っている
// ものは別に見ます。
func TestNoPrivateKeyIsCommitted(t *testing.T) {
	root := repoRoot(t)
	out, err := runGit(t, root, "ls-files", "-z")
	if err != nil {
		t.Fatalf("git ls-files: %v", err)
	}
	files := strings.Split(strings.TrimRight(out, "\x00"), "\x00")
	if len(files) < 500 {
		t.Fatalf("追跡ファイルが %d 件しか見えません。**走査が届いていない緑**です", len(files))
	}
	checked := 0
	for _, f := range files {
		if !strings.HasSuffix(f, ".pem") && !strings.HasSuffix(f, ".key") {
			continue
		}
		checked++
		b, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			continue // 作業ツリーに無い（sparse 等）
		}
		s := string(b)
		for _, marker := range []string{
			"BEGIN PRIVATE KEY", "BEGIN RSA PRIVATE KEY",
			"BEGIN EC PRIVATE KEY", "BEGIN ENCRYPTED PRIVATE KEY",
			"BEGIN OPENSSH PRIVATE KEY",
		} {
			if strings.Contains(s, marker) {
				t.Errorf("**%s が秘密鍵を含んだままコミットされています**（%s）", f, marker)
			}
		}
	}
	if checked == 0 {
		t.Fatal("`.pem` / `.key` を 1 件も見ていません。**走査が届いていない緑**です")
	}
	t.Logf("追跡ファイル %d 件のうち、鍵らしき %d 件を読みました", len(files), checked)
}

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	// server/internal/signkey → リポジトリのルート
	root := filepath.Clean(filepath.Join(wd, "..", "..", ".."))
	if _, err := os.Stat(filepath.Join(root, ".gitignore")); err != nil {
		t.Fatalf("リポジトリのルートを見つけられません（%s）: %v", root, err)
	}
	return root
}

func runGit(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	b, err := cmd.Output()
	return string(b), err
}
