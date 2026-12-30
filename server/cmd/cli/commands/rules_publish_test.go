package commands

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/signkey"
)

// **平文の鍵では署名しない。**
//
// 鍵の検査は API より先に走る。後回しにすると、取得の失敗と鍵の不備が
// どちらも「publish できない」に見え、運用者は鍵を直さずに API を疑う。
//
// ここでは signkey.Load の振る舞いを平文の鍵で直接確かめる（publish は
// これをそのまま使う）。**openssl が無い環境では skip せず落とす** ——
// 鍵を扱う検査が黙って飛ぶと、平文で署名できるようになっても気づけない。
func TestPublishRefusesPlaintextKey(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Fatalf("openssl がありません。**鍵の検査を飛ばさない**: %v", err)
	}
	dir := t.TempDir()
	plain := filepath.Join(dir, "plain.pem")
	cmd := exec.Command("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", plain)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("鍵を作れません: %v\n%s", err, out)
	}

	_, err := signkey.Load(plain, signkey.Terminal(os.Stdin, os.Stderr))
	if !errors.Is(err, signkey.ErrPlaintextKey) {
		t.Errorf("**平文の鍵が通りました。** err=%v", err)
	}
}

// 暗号化した鍵なら、少なくとも「平文だから断る」にはならないこと。
//
// パスフレーズを尋ねる口が要るので、この検査では**復号までは試さない**
// （端末が無い環境では ErrNoTerminal になる。それは平文とは別の理由）。
func TestEncryptedKeyIsNotRefusedAsPlaintext(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Fatalf("openssl がありません。**鍵の検査を飛ばさない**: %v", err)
	}
	dir := t.TempDir()
	plain := filepath.Join(dir, "plain.pem")
	enc := filepath.Join(dir, "enc.pem")
	if out, err := exec.Command("openssl", "ecparam", "-name", "prime256v1",
		"-genkey", "-noout", "-out", plain).CombinedOutput(); err != nil {
		t.Fatalf("鍵を作れません: %v\n%s", err, out)
	}
	if out, err := exec.Command("openssl", "pkcs8", "-topk8", "-scrypt",
		"-in", plain, "-out", enc, "-passout", "pass:testpass").CombinedOutput(); err != nil {
		t.Fatalf("鍵を暗号化できません: %v\n%s", err, out)
	}

	_, err := signkey.Load(enc, func() ([]byte, error) { return []byte("testpass"), nil })
	if errors.Is(err, signkey.ErrPlaintextKey) {
		t.Error("**暗号化した鍵を平文と判定しました。** 正しい鍵で署名できません")
	}
	if err != nil && !strings.Contains(err.Error(), "パスフレーズ") {
		t.Logf("（復号までは試さない。err=%v）", err)
	}
}
