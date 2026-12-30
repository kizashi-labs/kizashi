// Package vendorsig verifies detached ECDSA signatures made with the vendor
// release key.
//
// なぜ agent 側に写しがあるのか
//
// サーバ側の同じ検証は `server/internal/license`（`SignDetached`/`VerifyDetached`）
// にあり、閉域向けオフラインバンドルの真正性はそれで担保されている。ただし
// `agent/` は別の Go モジュールなので import できない。写しがあるのはそれだけの
// 理由で、**持ち込んでいるのは検証側だけ**——秘密鍵も署名関数もここには無い。
// 公開鍵は公開してよい値なので、複製しても攻撃面は増えない。
//
// 鍵がサーバ側とずれると、正しい署名を「不正」と判定して更新が止まる（安全側に
// 倒れるが、原因が分かりにくい故障になる）。ドリフトは `verify_test.go` の
// TestVendorKeyMatchesServer が捕捉する。
//
// この検証が守る脅威
//
// エージェントの自動更新は、バイナリと期待 SHA-256 を**同じサーバから同じ経路で**
// 受け取っていた。チェックサムが証明するのは「転送中に壊れていないこと」だけで、
// 「誰が作ったか」ではない。配布サーバを取られた攻撃者はバイナリとチェックサムを
// 両方差し替えられ、その先には SYSTEM / root で常駐するプロセスがある。署名は
// 「サーバを信じなくても作者を検証できる」状態にするためのもの（台帳 P1-9）。
package vendorsig

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"sync"
)

// VendorPublicKey は署名検証に使う ECDSA P-256 公開鍵。
//
// SECURITY: 公開鍵なのでリポジトリに含めて問題ない。対となる秘密鍵は
// リポジトリにも CI のシークレットにも置かないこと——ビルド環境に秘密鍵が
// あると、ビルド環境の侵害がそのまま正規署名の偽造になり、この検証の意味が
// 消える（docs/design/配布認証設計.md が「生成と署名を分けた」のと同じ理由）。
//
// 値は server/internal/license/signer.go の vendorPublicKey と同一でなければ
// ならない。片方だけ差し替えると更新が全台で止まる。
const VendorPublicKey = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEpZbcYaJEzqeApKFM9qlMvzqGSwhQ
DIyAWBUvjwIXLQnK3bUmCPDvPGxJ0vuHf8/DeXI1kCge7Xhh2uIE4PHK4g==
-----END PUBLIC KEY-----`

// ecdsaSignature is the ASN.1 structure an ECDSA signature marshals to.
// Must stay identical to the server's encoding.
type ecdsaSignature struct {
	R, S *big.Int
}

var (
	keyOnce sync.Once
	keyVal  *ecdsa.PublicKey
	keyErr  error
)

// parseVendorKey parses VendorPublicKey once and caches the result.
func parseVendorKey() (*ecdsa.PublicKey, error) {
	keyOnce.Do(func() {
		keyVal, keyErr = ParseKey(VendorPublicKey)
	})
	return keyVal, keyErr
}

// ParseKey parses a PKIX PEM public key. Exported for tests that need to verify
// against an ephemeral key; production code always goes through Verify.
func ParseKey(pemText string) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		return nil, errors.New("公開鍵の PEM ブロックがありません")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("公開鍵を解釈できません: %w", err)
	}
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("公開鍵が ECDSA ではありません")
	}
	return ecPub, nil
}

// Verify checks a base64 (standard encoding) ASN.1 ECDSA signature over payload
// against the vendor public key.
func Verify(payload []byte, signatureB64 string) error {
	pub, err := parseVendorKey()
	if err != nil {
		return fmt.Errorf("署名検証の鍵を読めません: %w", err)
	}
	return VerifyWith(pub, payload, signatureB64)
}

// VerifyWith is Verify against an explicit key.
//
// 鍵を差し替えられる形にしてあるのはテストのため。ベンダ鍵を書き換える API を
// 生やすと、その1関数が署名検証全体の抜け道になる——**検証を無効化できる入口を
// 増やさずに、同じ検証コードを別の鍵で通せる**ようにするのが狙い
// (server/internal/license/detached.go と同じ方針)。
func VerifyWith(pub *ecdsa.PublicKey, payload []byte, signatureB64 string) error {
	// 署名が空のときも必ず失敗させる。「署名が無い＝検証をとばす」にすると、
	// 攻撃者は署名ファイルを削るだけで検証を外せる。
	if signatureB64 == "" {
		return errors.New("署名がありません")
	}
	sigBytes, err := base64.StdEncoding.DecodeString(signatureB64)
	if err != nil {
		return fmt.Errorf("署名を base64 として解釈できません: %w", err)
	}
	var sig ecdsaSignature
	if _, err := asn1.Unmarshal(sigBytes, &sig); err != nil {
		return fmt.Errorf("署名の形式が不正です: %w", err)
	}
	digest := sha256.Sum256(payload)
	if !ecdsa.Verify(pub, digest[:], sig.R, sig.S) {
		return errors.New("署名が一致しません（改ざんされたか、別の鍵で署名されています）")
	}
	return nil
}
