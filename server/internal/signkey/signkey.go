// Package signkey reads the vendor signing key from a passphrase-encrypted
// PKCS#8 file, asking for the passphrase on an interactive terminal only.
//
// signkey はベンダ署名鍵（releasegen が release.json に署名する鍵）を読みます。
//
// ★**平文の鍵は読みません。** 2026-09-29 まで鍵は開発機のリポジトリ直下に平文で
// 置かれ、その機で動く全セッションが誰の確認も経ずに署名できる状態でした。
// （同日の 1.4.20・1.4.21 の署名は、当初「立ち会いなし」と記録しましたが、
// 会話記録を調べると署名したセッションは無く、利用者の端末で行われていました。
// 問題は「誰かが勝手に署名した」ことではなく「勝手に署名できた」ことです。
// 経緯は docs/ops/リリース署名手順.md の「なぜこうしたか」。）
// 署名に要るのを「ファイル」から「ファイル＋利用者の頭の中にあるパスフレーズ」に
// 変えるのがこのパッケージの目的です。
//
// ★**パスフレーズは端末からしか受け取りません。** 引数・環境変数・ファイル・
// 標準入力のパイプで渡す口はありません。どれもログ、プロセス一覧、シェルの履歴、
// セッションの会話記録のどこかに残り、残ったものは次のセッションが使えます。
// 端末が無ければ（パイプ・CI・セッションからの実行）、パスフレーズを尋ねる前に
// 止まります。
//
// 読める形式は `openssl pkcs8 -topk8` が書く暗号化 PKCS#8
// （`-----BEGIN ENCRYPTED PRIVATE KEY-----`）のうち、PBES2 の次の組み合わせだけです:
//
//	鍵導出:  scrypt、または PBKDF2（HMAC-SHA256 / SHA384 / SHA512）
//	暗号化:  AES-128/192/256-CBC
//
// `-scrypt` でも `-v2 aes-256-cbc`（OpenSSL 1.1 以降の既定 PRF は HMAC-SHA256）でも
// 作れます。PBES1・3DES・HMAC-SHA1 は読みません。Go 標準の x509.DecryptPEMBlock
// （`Proc-Type: 4,ENCRYPTED` の旧形式）は非推奨で、パディングオラクルに弱く
// 鍵導出も MD5 1 回なので使いません。
package signkey

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"

	"golang.org/x/crypto/scrypt"
	"golang.org/x/term"
)

// PassphraseFunc returns the passphrase for the key. The caller zeroes the
// returned slice after use.
type PassphraseFunc func() ([]byte, error)

var (
	// ErrPlaintextKey は鍵ファイルが暗号化されていないときに返ります。
	ErrPlaintextKey = errors.New("署名鍵が暗号化されていません。平文の鍵では署名しません" +
		"（暗号化の手順は docs/ops/リリース署名手順.md の「鍵を暗号化する」）")

	// ErrNoTerminal はパスフレーズを尋ねる端末が無いときに返ります。
	ErrNoTerminal = errors.New("パスフレーズを尋ねる端末がありません。署名は利用者が端末から" +
		"パスフレーズを打ち込んだときだけ行います（パイプ・CI・セッションからは署名できません）")

	// ErrWrongPassphrase はパスフレーズが違う（または鍵ファイルが壊れている）ときに返ります。
	// どちらかは区別できません。区別できる作りは、推測の手がかりを与えます。
	ErrWrongPassphrase = errors.New("鍵を復号できません。パスフレーズが違うか、鍵ファイルが壊れています")
)

// Load reads an encrypted PKCS#8 ECDSA key from path. The passphrase is
// obtained from pass only after the file has been confirmed to be encrypted,
// so a plaintext key is refused without prompting.
func Load(path string, pass PassphraseFunc) (*ecdsa.PrivateKey, error) {
	// #nosec G304 -- 運用者が明示的に渡す鍵ファイルのパス。
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b, pass)
}

// Parse is Load for bytes already in memory.
func Parse(pemBytes []byte, pass PassphraseFunc) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("PEM ブロックがありません")
	}
	switch block.Type {
	case "ENCRYPTED PRIVATE KEY":
	case "EC PRIVATE KEY", "PRIVATE KEY":
		if _, legacy := block.Headers["DEK-Info"]; legacy {
			return nil, errors.New("旧形式の暗号化（Proc-Type: 4,ENCRYPTED）は読みません。" +
				"`openssl pkcs8 -topk8 -scrypt` で PKCS#8 に変換してください")
		}
		return nil, ErrPlaintextKey
	default:
		return nil, fmt.Errorf("署名鍵ではない PEM です（%s）", block.Type)
	}

	// 形式を先に確かめてから尋ねる。読めない形式でパスフレーズを打たせない。
	params, err := parseEncrypted(block.Bytes)
	if err != nil {
		return nil, err
	}

	p, err := pass()
	if err != nil {
		return nil, err
	}
	defer zero(p)
	if len(p) == 0 {
		return nil, errors.New("パスフレーズが空です")
	}

	der, err := params.decrypt(p)
	if err != nil {
		return nil, err
	}
	defer zero(der)

	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		// パディングが偶然合った誤りのパスフレーズはここに来る。
		return nil, ErrWrongPassphrase
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("ECDSA の鍵ではありません（%T）", k)
	}
	return ec, nil
}

// Terminal returns a PassphraseFunc that reads the passphrase from in with
// echo disabled, writing the prompt to prompt. It fails with ErrNoTerminal
// when in is not a terminal, without reading from it.
//
// in には os.Stdin を渡します。パイプやファイルが繋がっていれば、その中身を
// 1 バイトも読まずに断ります（signkey_test.go が固定）。
func Terminal(in *os.File, prompt io.Writer) PassphraseFunc {
	return func() ([]byte, error) {
		fd := int(in.Fd()) // #nosec G115 -- ファイル記述子は int に収まる。
		if !term.IsTerminal(fd) {
			return nil, ErrNoTerminal
		}
		_, _ = fmt.Fprint(prompt, "署名鍵のパスフレーズ: ")
		p, err := term.ReadPassword(fd)
		_, _ = fmt.Fprintln(prompt)
		if err != nil {
			return nil, fmt.Errorf("パスフレーズを読めません: %w", err)
		}
		return p, nil
	}
}

// ─── 暗号化 PKCS#8（RFC 5958 / RFC 8018 / RFC 7914）────────────────────────
//
// 汎用ライブラリ（github.com/youmark/pkcs8 など）を足さずに最小の実装にしている理由:
// 読む形式を上の組み合わせだけに絞りたい（汎用ライブラリは 3DES や PBES1 も黙って
// 読む）、署名鍵の経路に第三者のコードを増やしたくない、部品（pbkdf2・scrypt・AES）は
// 標準ライブラリと既存依存の x/crypto で揃う。OpenSSL が書いたファイルを読めることは
// signkey_test.go が openssl コマンドで確かめる。

var (
	oidPBES2  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidScrypt = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11591, 4, 11}

	oidHMACSHA1   = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 7}
	oidHMACSHA256 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidHMACSHA384 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 10}
	oidHMACSHA512 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 11}

	oidAES128CBC = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
	oidAES192CBC = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22}
	oidAES256CBC = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
)

// 鍵導出の重さの上限。鍵ファイルに書かれた値で何分も（何 GB も）回らないように。
// OpenSSL の既定は PBKDF2 2048 回、scrypt N=16384 r=8 p=1。
const (
	maxPBKDF2Iter  = 10_000_000
	maxScryptN     = 1 << 20
	maxScryptMemRP = 64 // r*p の上限。N=2^20, r=8, p=1 で 1 GiB。
)

type encryptedPrivateKeyInfo struct {
	Algo          pkix.AlgorithmIdentifier
	EncryptedData []byte
}

type pbes2Params struct {
	KDF    pkix.AlgorithmIdentifier
	Cipher pkix.AlgorithmIdentifier
}

type pbkdf2Params struct {
	Salt       []byte
	Iterations int
	KeyLength  int                      `asn1:"optional"`
	PRF        pkix.AlgorithmIdentifier `asn1:"optional"`
}

type scryptParams struct {
	Salt      []byte
	N         int
	R         int
	P         int
	KeyLength int `asn1:"optional"`
}

type decrypter struct {
	deriveKey  func(pass []byte, keyLen int) ([]byte, error)
	keyLen     int
	iv         []byte
	ciphertext []byte
}

func parseEncrypted(der []byte) (*decrypter, error) {
	var info encryptedPrivateKeyInfo
	if rest, err := asn1.Unmarshal(der, &info); err != nil || len(rest) != 0 {
		return nil, errors.New("暗号化 PKCS#8 として読めません")
	}
	if !info.Algo.Algorithm.Equal(oidPBES2) {
		return nil, fmt.Errorf("PBES2 以外の暗号化は読みません（%s）。"+
			"`openssl pkcs8 -topk8 -scrypt` で作り直してください", info.Algo.Algorithm)
	}
	var p pbes2Params
	if rest, err := asn1.Unmarshal(info.Algo.Parameters.FullBytes, &p); err != nil || len(rest) != 0 {
		return nil, errors.New("PBES2 のパラメータを読めません")
	}

	d := &decrypter{ciphertext: info.EncryptedData}
	switch {
	case p.Cipher.Algorithm.Equal(oidAES128CBC):
		d.keyLen = 16
	case p.Cipher.Algorithm.Equal(oidAES192CBC):
		d.keyLen = 24
	case p.Cipher.Algorithm.Equal(oidAES256CBC):
		d.keyLen = 32
	default:
		return nil, fmt.Errorf("AES-CBC 以外の暗号は読みません（%s）", p.Cipher.Algorithm)
	}
	if rest, err := asn1.Unmarshal(p.Cipher.Parameters.FullBytes, &d.iv); err != nil || len(rest) != 0 || len(d.iv) != aes.BlockSize {
		return nil, errors.New("AES-CBC の IV を読めません")
	}
	if len(d.ciphertext) == 0 || len(d.ciphertext)%aes.BlockSize != 0 {
		return nil, errors.New("暗号文の長さが AES のブロック長の倍数ではありません")
	}

	switch {
	case p.KDF.Algorithm.Equal(oidPBKDF2):
		var kp pbkdf2Params
		if rest, err := asn1.Unmarshal(p.KDF.Parameters.FullBytes, &kp); err != nil || len(rest) != 0 {
			return nil, errors.New("PBKDF2 のパラメータを読めません")
		}
		if kp.KeyLength != 0 && kp.KeyLength != d.keyLen {
			return nil, errors.New("PBKDF2 の鍵長が暗号と合いません")
		}
		if kp.Iterations < 1 || kp.Iterations > maxPBKDF2Iter {
			return nil, fmt.Errorf("PBKDF2 の反復回数が範囲外です（%d）", kp.Iterations)
		}
		var h func() hash.Hash
		switch {
		case kp.PRF.Algorithm.Equal(oidHMACSHA256):
			h = sha256.New
		case kp.PRF.Algorithm.Equal(oidHMACSHA384):
			h = sha512.New384
		case kp.PRF.Algorithm.Equal(oidHMACSHA512):
			h = sha512.New
		case len(kp.PRF.Algorithm) == 0, kp.PRF.Algorithm.Equal(oidHMACSHA1):
			// 省略時の既定は HMAC-SHA1（RFC 8018）。OpenSSL 1.0 以前が書く形。
			return nil, errors.New("PBKDF2 の HMAC-SHA1 は読みません。" +
				"`openssl pkcs8 -topk8 -scrypt` で作り直してください")
		default:
			return nil, fmt.Errorf("PBKDF2 の PRF を読めません（%s）", kp.PRF.Algorithm)
		}
		d.deriveKey = func(pass []byte, keyLen int) ([]byte, error) {
			return pbkdf2.Key(h, string(pass), kp.Salt, kp.Iterations, keyLen)
		}
	case p.KDF.Algorithm.Equal(oidScrypt):
		var sp scryptParams
		if rest, err := asn1.Unmarshal(p.KDF.Parameters.FullBytes, &sp); err != nil || len(rest) != 0 {
			return nil, errors.New("scrypt のパラメータを読めません")
		}
		if sp.KeyLength != 0 && sp.KeyLength != d.keyLen {
			return nil, errors.New("scrypt の鍵長が暗号と合いません")
		}
		if sp.N < 2 || sp.N > maxScryptN || sp.N&(sp.N-1) != 0 ||
			sp.R < 1 || sp.P < 1 || sp.R*sp.P > maxScryptMemRP {
			return nil, fmt.Errorf("scrypt のパラメータが範囲外です（N=%d r=%d p=%d）", sp.N, sp.R, sp.P)
		}
		d.deriveKey = func(pass []byte, keyLen int) ([]byte, error) {
			return scrypt.Key(pass, sp.Salt, sp.N, sp.R, sp.P, keyLen)
		}
	default:
		return nil, fmt.Errorf("PBKDF2 / scrypt 以外の鍵導出は読みません（%s）", p.KDF.Algorithm)
	}
	return d, nil
}

func (d *decrypter) decrypt(pass []byte) ([]byte, error) {
	key, err := d.deriveKey(pass, d.keyLen)
	if err != nil {
		return nil, fmt.Errorf("鍵導出に失敗しました: %w", err)
	}
	defer zero(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(d.ciphertext))
	cipher.NewCBCDecrypter(block, d.iv).CryptBlocks(out, d.ciphertext)

	// PKCS#7 パディング。誤りの理由は区別せずに返す。
	n := int(out[len(out)-1])
	if n == 0 || n > aes.BlockSize || !bytes.Equal(out[len(out)-n:], bytes.Repeat([]byte{byte(n)}, n)) {
		zero(out)
		return nil, ErrWrongPassphrase
	}
	return out[:len(out)-n], nil
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
