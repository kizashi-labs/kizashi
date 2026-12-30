package keyfile

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestWriteAtomic_WritesAndReplaces(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.key")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomic(path, []byte("new")); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "new" {
		t.Fatalf("content = %q, want %q", got, "new")
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".agent.key.tmp-*")); len(left) != 0 {
		t.Errorf("一時ファイルが残っています: %v", left)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if perm := fi.Mode().Perm(); perm&0o077 != 0 {
			t.Errorf("鍵のモード = %v, 所有者以外に権限があります", perm)
		}
	}
}

// 書けないディレクトリでは失敗を返し、中途半端なファイルを残さないこと。
func TestWriteAtomic_MissingDirFails(t *testing.T) {
	if err := WriteAtomic(filepath.Join(t.TempDir(), "no-such-dir", "agent.key"), []byte("k")); err == nil {
		t.Fatal("存在しないディレクトリへの書き込みが成功しました")
	}
}

// 鍵がまだ無い（未登録）・パス未設定のときは何もしないこと。
func TestAudit_MissingOrUnsetIsQuiet(t *testing.T) {
	if err := Audit(""); err != nil {
		t.Errorf("Audit(\"\") = %v, want nil", err)
	}
	if err := Audit(filepath.Join(t.TempDir(), "agent.key")); err != nil {
		t.Errorf("鍵が無いときの Audit = %v, want nil", err)
	}
}

// Windows の鍵に付ける DACL が、継承を切り（P）、SYSTEM と Administrators の
// 2 つだけに与え、子へ継承させる印（OI/CI）も継承された印（ID）も持たないこと。
// SDDL を実際に適用して確かめるのは Windows 限定のテスト
// （keyfile_windows_test.go）で、ここは文字列の形だけを全 OS で見る。
func TestKeySDDL_IsProtectedAndOnlySystemAndAdministrators(t *testing.T) {
	const head = "D:P("
	if !strings.HasPrefix(keySDDL, head) || !strings.HasSuffix(keySDDL, ")") {
		t.Fatalf("keySDDL = %q: 保護された DACL（%q で始まる）ではありません", keySDDL, "D:P")
	}
	var trustees []string
	for _, ace := range strings.Split(keySDDL[len(head):len(keySDDL)-1], ")(") {
		// ace_type;ace_flags;rights;object_guid;inherit_object_guid;account_sid
		f := strings.Split(ace, ";")
		if len(f) != 6 {
			t.Fatalf("ACE %q の形が読めません", ace)
		}
		if f[0] != "A" || f[1] != "" || f[2] != "FA" {
			t.Errorf("ACE %q: 許可・フラグ無し・フルコントロール以外です", ace)
		}
		trustees = append(trustees, f[5])
	}
	if got := strings.Join(trustees, ","); got != "SY,BA" {
		t.Errorf("keySDDL の相手 = %s, want SY,BA（SYSTEM と Administrators だけ）", got)
	}
}

// 秘密鍵を PEM にして書く経路と agent.token を書く経路は、すべて
// keyfile.WriteAtomic を通ること。
// 2026-09-29 の件は「0600 で書いたから安全」という前提が Windows で成り立たな
// かったもので、同じ前提の新しい経路（別のパスへの書き出し、別形式での書き直し）
// が増えても、ここで気づけるようにする。
func TestEveryPrivateKeyWriterUsesKeyfile(t *testing.T) {
	// 秘密鍵を PEM に包む箇所と、REST の秘密値（agent.token）のファイル名を
	// 持つ箇所。ここに当たるファイルは秘密をディスクに書き得る。
	encodes := regexp.MustCompile(`"(RSA |EC )?PRIVATE KEY"|"agent\.token"`)
	// ディスクに書かないもの（理由つき）。
	notWritten := map[string]string{
		"cmd/fleet-sim/main.go": "模擬端末の鍵をメモリに持つだけで、ディスクに書かない",
	}
	root := filepath.Join("..", "..")
	var writers []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); name == "vendor" || name == "testdata" || strings.HasPrefix(name, ".") && path != root {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if strings.HasPrefix(rel, "internal/keyfile/") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !encodes.Match(b) {
			return nil
		}
		if _, ok := notWritten[rel]; ok {
			return nil
		}
		writers = append(writers, rel)
		if !strings.Contains(string(b), "keyfile.WriteAtomic(") {
			t.Errorf("%s は秘密鍵か agent.token を扱っていますが、keyfile.WriteAtomic を通していません。"+
				"Windows では 0600 が効かず、ディレクトリの ACL を継承します", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// 走査が空振りしていないこと（鍵の登録と更新、秘密値の保存は必ず見つかるはず）。
	for _, want := range []string{"internal/enrollment/enrollment.go", "internal/transport/grpc_client.go", "internal/agentauth/agentauth.go"} {
		if !slices.Contains(writers, want) {
			t.Errorf("%s が走査に掛かりません（見つかったもの: %v）。検査が何も見ていない形です", want, writers)
		}
	}
}

// Linux・macOS: 所有者以外も読める既存の鍵を、Audit がエラーで知らせること
// （絞りはしない。理由は keyfile_other.go の auditOS）。
func TestAudit_ReportsGroupReadableKeyOnUnix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows は keyfile_windows_test.go の TestAudit_RestrictsExistingBroadKeyWhenElevated")
	}
	path := filepath.Join(t.TempDir(), "agent.key")
	if err := os.WriteFile(path, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Audit(path); err != nil {
		t.Fatalf("0600 の鍵で Audit = %v, want nil", err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := Audit(path); err == nil {
		t.Fatal("0640 の鍵で Audit がエラーを返しません")
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o640 {
		t.Errorf("Audit が Linux・macOS で鍵のモードを変えました: %v", fi.Mode().Perm())
	}
}
