// Package signkeytest writes throwaway encrypted signing keys for tests.
//
// ★**試験専用。** ここで作る鍵はすべて使い捨てで、本物の署名鍵を扱うコードから
// import しないこと。書く形は `openssl pkcs8 -topk8 -scrypt` と同じ（PBES2 +
// scrypt + AES-256-CBC）。OpenSSL が書いたものを読めることは signkey の試験が
// openssl コマンドで別に確かめている。
package signkeytest

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/scrypt"
)

var (
	oidPBES2     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidScrypt    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11591, 4, 11}
	oidAES256CBC = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
)

// EncryptedKey generates a throwaway P-256 key, encrypts it with pass and
// writes it under t.TempDir. It returns the path and the key.
func EncryptedKey(t testing.TB, pass string) (string, *ecdsa.PrivateKey) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "priv.enc.pem")
	if err := os.WriteFile(path, Encrypt(t, k, pass), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, k
}

// PlaintextKey writes a throwaway key in the plaintext SEC1 form the tools
// used to read (`-----BEGIN EC PRIVATE KEY-----`).
func PlaintextKey(t testing.TB) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "priv.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Encrypt returns k as an encrypted PKCS#8 PEM.
func Encrypt(t testing.TB, k *ecdsa.PrivateKey, pass string) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	salt, iv := make([]byte, 16), make([]byte, aes.BlockSize)
	if _, err := rand.Read(salt); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(iv); err != nil {
		t.Fatal(err)
	}
	key, err := scrypt.Key([]byte(pass), salt, 1<<14, 8, 1, 32)
	if err != nil {
		t.Fatal(err)
	}
	n := aes.BlockSize - len(der)%aes.BlockSize
	plain := append(der, bytes.Repeat([]byte{byte(n)}, n)...)
	blk, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	ct := make([]byte, len(plain))
	cipher.NewCBCEncrypter(blk, iv).CryptBlocks(ct, plain)

	params, _ := asn1.Marshal(struct {
		Salt    []byte
		N, R, P int
	}{salt, 1 << 14, 8, 1})
	ivDER, _ := asn1.Marshal(iv)
	pbes2, _ := asn1.Marshal(struct{ KDF, Cipher pkix.AlgorithmIdentifier }{
		pkix.AlgorithmIdentifier{Algorithm: oidScrypt, Parameters: asn1.RawValue{FullBytes: params}},
		pkix.AlgorithmIdentifier{Algorithm: oidAES256CBC, Parameters: asn1.RawValue{FullBytes: ivDER}},
	})
	info, err := asn1.Marshal(struct {
		Algo pkix.AlgorithmIdentifier
		Data []byte
	}{pkix.AlgorithmIdentifier{Algorithm: oidPBES2, Parameters: asn1.RawValue{FullBytes: pbes2}}, ct})
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: info})
}
