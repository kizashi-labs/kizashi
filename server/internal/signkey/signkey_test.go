package signkey

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/scrypt"

	"github.com/edr-platform/server/internal/license"
)

// ★ **ここで使う鍵はすべてテストの中で作る使い捨て。** 本物の署名鍵を
// リポジトリやテストデータに置かないこと。

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func pkcs8DER(t *testing.T, k *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// encryptPBES2 は OpenSSL の `pkcs8 -topk8` と同じ形を作る暗号化。製品は復号
// （Parse）しか持たないので、これは製品の写しではなく、製品に食わせる入力を作る側。
// 読み手と同じ人が書いた書き手なので、これだけでは「OpenSSL が書いたものを
// 読める」ことは言えない —— それは下の TestReadsWhatOpenSSLWrites が確かめる。
func encryptPBES2(t *testing.T, der []byte, pass string, kdf string, prf asn1.ObjectIdentifier) []byte {
	t.Helper()
	salt := make([]byte, 16)
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(salt); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(iv); err != nil {
		t.Fatal(err)
	}

	var key []byte
	var kdfAlg pkix.AlgorithmIdentifier
	switch kdf {
	case "scrypt":
		var err error
		key, err = scrypt.Key([]byte(pass), salt, 1<<14, 8, 1, 32)
		if err != nil {
			t.Fatal(err)
		}
		params, _ := asn1.Marshal(scryptParams{Salt: salt, N: 1 << 14, R: 8, P: 1})
		kdfAlg = pkix.AlgorithmIdentifier{Algorithm: oidScrypt, Parameters: asn1.RawValue{FullBytes: params}}
	case "pbkdf2":
		h := sha256.New
		if prf.Equal(oidHMACSHA1) {
			key, _ = pbkdf2.Key(sha1.New, pass, salt, 2048, 32)
		} else {
			key, _ = pbkdf2.Key(h, pass, salt, 2048, 32)
		}
		params, _ := asn1.Marshal(pbkdf2Params{Salt: salt, Iterations: 2048,
			PRF: pkix.AlgorithmIdentifier{Algorithm: prf, Parameters: asn1.NullRawValue}})
		kdfAlg = pkix.AlgorithmIdentifier{Algorithm: oidPBKDF2, Parameters: asn1.RawValue{FullBytes: params}}
	default:
		t.Fatalf("unknown kdf %s", kdf)
	}

	n := aes.BlockSize - len(der)%aes.BlockSize
	plain := append(append([]byte{}, der...), []byte(strings.Repeat(string(rune(n)), n))...)
	block, _ := aes.NewCipher(key)
	ct := make([]byte, len(plain))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, plain)

	ivDER, _ := asn1.Marshal(iv)
	pbes2, _ := asn1.Marshal(pbes2Params{
		KDF:    kdfAlg,
		Cipher: pkix.AlgorithmIdentifier{Algorithm: oidAES256CBC, Parameters: asn1.RawValue{FullBytes: ivDER}},
	})
	info, err := asn1.Marshal(encryptedPrivateKeyInfo{
		Algo:          pkix.AlgorithmIdentifier{Algorithm: oidPBES2, Parameters: asn1.RawValue{FullBytes: pbes2}},
		EncryptedData: ct,
	})
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: info})
}

func static(p string) PassphraseFunc {
	return func() ([]byte, error) { return []byte(p), nil }
}

// 呼ばれたら失敗するパスフレーズ関数。「尋ねる前に断る」ことを確かめる。
func mustNotAsk(t *testing.T) PassphraseFunc {
	return func() ([]byte, error) {
		t.Helper()
		t.Error("パスフレーズを尋ねています。この鍵は尋ねる前に断るべきです")
		return []byte("x"), nil
	}
}

func assertSigns(t *testing.T, got *ecdsa.PrivateKey, want *ecdsa.PrivateKey) {
	t.Helper()
	if !got.PublicKey.Equal(&want.PublicKey) {
		t.Fatal("復号した鍵が元の鍵と一致しません")
	}
	msg := []byte(`{"version":"1.4.2"}`)
	sig, err := license.SignDetached(got, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := license.VerifyDetachedWith(&want.PublicKey, msg, sig); err != nil {
		t.Fatalf("署名が元の公開鍵で検証できません: %v", err)
	}
}

// ─── 正しいパスフレーズで署名できる / 誤りは拒否 ────────────────────────────

func TestCorrectPassphraseSigns(t *testing.T) {
	for _, kdf := range []string{"scrypt", "pbkdf2"} {
		t.Run(kdf, func(t *testing.T) {
			k := newKey(t)
			enc := encryptPBES2(t, pkcs8DER(t, k), "correct horse", kdf, oidHMACSHA256)
			got, err := Parse(enc, static("correct horse"))
			if err != nil {
				t.Fatal(err)
			}
			assertSigns(t, got, k)
		})
	}
}

func TestWrongPassphraseIsRefused(t *testing.T) {
	for _, kdf := range []string{"scrypt", "pbkdf2"} {
		t.Run(kdf, func(t *testing.T) {
			enc := encryptPBES2(t, pkcs8DER(t, newKey(t)), "correct horse", kdf, oidHMACSHA256)
			for _, wrong := range []string{"correct hors", "Correct horse", "correct horse "} {
				if _, err := Parse(enc, static(wrong)); !errors.Is(err, ErrWrongPassphrase) {
					t.Errorf("%q: err = %v, want ErrWrongPassphrase", wrong, err)
				}
			}
		})
	}
}

func TestEmptyPassphraseIsRefused(t *testing.T) {
	enc := encryptPBES2(t, pkcs8DER(t, newKey(t)), "p", "scrypt", nil)
	if _, err := Parse(enc, static("")); err == nil {
		t.Fatal("空のパスフレーズで通っています")
	}
}

// ─── 平文の鍵は、尋ねる前に拒否 ────────────────────────────────────────────
//
// ★**ここがこの修正の核の 1 つ。** 平文の鍵を読めると、ファイルに届く全主体が
// 利用者の立ち会いなしに署名できる（2026-09-29 まで実際にそうだった）。

func TestPlaintextKeyIsRefused(t *testing.T) {
	k := newKey(t)
	sec1, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{
		// releasegen が今まで読んでいた形（openssl ec の既定出力）
		"SEC1 (EC PRIVATE KEY)": pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1}),
		// openssl pkcs8 -topk8 -nocrypt / genpkey の既定出力
		"PKCS#8 (PRIVATE KEY)": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8DER(t, k)}),
	}
	for name, p := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse(p, mustNotAsk(t)); !errors.Is(err, ErrPlaintextKey) {
				t.Fatalf("err = %v, want ErrPlaintextKey", err)
			}
		})
	}
}

// Go 標準の x509.DecryptPEMBlock が読む旧形式（openssl ec -aes256）も読まない。
func TestLegacyProcTypeEncryptionIsRefused(t *testing.T) {
	p := pem.EncodeToMemory(&pem.Block{
		Type: "EC PRIVATE KEY",
		Headers: map[string]string{
			"Proc-Type": "4,ENCRYPTED",
			"DEK-Info":  "AES-256-CBC,00112233445566778899AABBCCDDEEFF",
		},
		Bytes: []byte("not really encrypted"),
	})
	_, err := Parse(p, mustNotAsk(t))
	if err == nil || errors.Is(err, ErrPlaintextKey) || !strings.Contains(err.Error(), "旧形式") {
		t.Fatalf("err = %v, want 旧形式の拒否", err)
	}
}

func TestSHA1PRFIsRefused(t *testing.T) {
	enc := encryptPBES2(t, pkcs8DER(t, newKey(t)), "p", "pbkdf2", oidHMACSHA1)
	if _, err := Parse(enc, mustNotAsk(t)); err == nil || !strings.Contains(err.Error(), "SHA1") {
		t.Fatalf("err = %v, want SHA1 の拒否", err)
	}
}

// ─── 端末が無ければ署名できない ─────────────────────────────────────────────
//
// ★**ここがこの修正の本体。** 「セッションが単独で署名できない」ことが目的で、
// セッション・CI・パイプからの実行には端末が無い。パイプにパスフレーズを流しても
// 1 バイトも読まずに断ることを固定する。

func TestPipeIsNotATerminal(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	const piped = "correct horse\n"
	if _, err := w.WriteString(piped); err != nil {
		t.Fatal(err)
	}
	w.Close()

	var prompt strings.Builder
	p, err := Terminal(r, &prompt)()
	if !errors.Is(err, ErrNoTerminal) {
		t.Fatalf("err = %v (got %q), want ErrNoTerminal", err, p)
	}
	if prompt.Len() != 0 {
		t.Errorf("端末が無いのに尋ねています: %q", prompt.String())
	}
	rest, _ := io.ReadAll(r)
	if string(rest) != piped {
		t.Errorf("パイプの中身を読んでいます（残り %q）", rest)
	}
}

func TestRegularFileIsNotATerminal(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "pass")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := Terminal(f, io.Discard)(); !errors.Is(err, ErrNoTerminal) {
		t.Fatalf("err = %v, want ErrNoTerminal", err)
	}
}

// 暗号化された鍵 + 端末の無い入力 = 署名できない、を Load の入口で。
func TestEncryptedKeyWithoutTerminalIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "priv.enc.pem")
	if err := os.WriteFile(path, encryptPBES2(t, pkcs8DER(t, newKey(t)), "p", "scrypt", nil), 0o600); err != nil {
		t.Fatal(err)
	}
	r, w, _ := os.Pipe()
	defer r.Close()
	_, _ = w.WriteString("p\n")
	w.Close()
	if _, err := Load(path, Terminal(r, io.Discard)); !errors.Is(err, ErrNoTerminal) {
		t.Fatalf("err = %v, want ErrNoTerminal", err)
	}
}

// ─── OpenSSL が書いたものを読める ───────────────────────────────────────────
//
// 利用者は手順書どおり openssl で暗号化する。上の encryptPBES2 は読み手と同じ
// 人が書いたので、両方が同じ誤りをしていても通ってしまう。ここで本物と突き合わせる。
// openssl が無い環境では飛ばす（Git for Windows には同梱されている）。

func TestReadsWhatOpenSSLWrites(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl がありません")
	}
	k := newKey(t)
	dir := t.TempDir()
	plain := filepath.Join(dir, "plain.pem")
	if err := os.WriteFile(plain, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8DER(t, k)}), 0o600); err != nil {
		t.Fatal(err)
	}
	// この試験の中で作った使い捨て鍵なので、パスフレーズを引数で渡してよい。
	const pass = "test-only passphrase"

	cases := []struct {
		name   string
		args   []string
		reject string // 空なら読めるべき
	}{
		{"-scrypt（手順書の推奨）", []string{"-scrypt"}, ""},
		{"-v2 aes-256-cbc（PBKDF2-HMAC-SHA256）", []string{"-v2", "aes-256-cbc"}, ""},
		{"-v2 aes-128-cbc -iter 600000", []string{"-v2", "aes-128-cbc", "-iter", "600000"}, ""},
		{"-v2 aes-256-cbc -v2prf hmacWithSHA512", []string{"-v2", "aes-256-cbc", "-v2prf", "hmacWithSHA512"}, ""},
		{"-v2prf hmacWithSHA1", []string{"-v2", "aes-256-cbc", "-v2prf", "hmacWithSHA1"}, "SHA1"},
		{"-v2 des3", []string{"-v2", "des3"}, "AES-CBC"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "enc.pem")
			args := append([]string{"pkcs8", "-topk8", "-in", plain, "-out", out, "-passout", "pass:" + pass}, c.args...)
			if b, err := exec.Command("openssl", args...).CombinedOutput(); err != nil {
				t.Skipf("openssl が %v を作れません: %v %s", c.args, err, b)
			}
			enc, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(enc), "BEGIN ENCRYPTED PRIVATE KEY") {
				t.Fatalf("暗号化されていません: %s", enc)
			}
			if c.reject != "" {
				if _, err := Parse(enc, mustNotAsk(t)); err == nil || !strings.Contains(err.Error(), c.reject) {
					t.Fatalf("err = %v, want %s の拒否", err, c.reject)
				}
				return
			}
			got, err := Parse(enc, static(pass))
			if err != nil {
				t.Fatal(err)
			}
			assertSigns(t, got, k)
			if _, err := Parse(enc, static(pass+"x")); !errors.Is(err, ErrWrongPassphrase) {
				t.Errorf("誤りのパスフレーズ: err = %v, want ErrWrongPassphrase", err)
			}
		})
	}
}
