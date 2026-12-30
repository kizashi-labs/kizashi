package cert

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// 読めない CA を作り直さないこと（見直し B8）。
//
// api を非 root へ移したとき、root 0600 の ca.key は「無い」ではなく「読めない」。
// 以前の NewCAManager は読めなければ理由を問わず新しい CA を作りに行き、書き込みが
// 権限で失敗することにだけ頼っていた。置き換わると配った全端末の証明書が
// 検証できなくなる。
//
// 権限で読めなくする形は root と Windows で再現できないので、ca.key を
// ディレクトリにして「無い以外の理由で読めない」を作る。
func TestNewCAManager_UnreadableKeyIsNotRegenerated(t *testing.T) {
	dir := t.TempDir()
	if _, err := NewCAManager(dir); err != nil {
		t.Fatalf("最初の CA を作れません: %v", err)
	}
	certPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")
	before, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(keyPath, 0o700); err != nil {
		t.Fatal(err)
	}

	m, err := NewCAManager(dir)
	if err == nil {
		t.Fatalf("読めない ca.key で成功しました（%v）。作り直した可能性があります", m != nil)
	}
	after, rerr := os.ReadFile(certPath)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("ca.crt が書き換わりました。読めない CA を新しい CA で置き換えています")
	}
}

// 「無い」ときは今までどおり作る（新しい配備の初回起動）。
func TestNewCAManager_MissingStillCreates(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "certs")
	if _, err := NewCAManager(dir); err != nil {
		t.Fatalf("無いときに作れません: %v", err)
	}
	for _, f := range []string{"ca.crt", "ca.key"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("%s がありません: %v", f, err)
		}
	}
}
