package license

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
)

// ─── デタッチ署名 ────────────────────────────────────────────────────────
//
// ライセンスキーは「ペイロードと署名を1本の文字列に繋げる」形式だが、オフライン
// バンドルのマニフェストはファイルとしてそのまま読めてほしい（人が中身を確認でき、
// jq で扱える）。そこで署名だけを別ファイルに置く形を用意する。
//
// 鍵は**ライセンスキーと同じ**ものを使う。閉域顧客はブローカーにもレジストリにも
// 到達できないので、オンラインの強制点が一切効かない。バンドルの真正性は署名でしか
// 担保できず、そのための鍵管理を二重に持つ理由はない
// (docs/design/配布認証設計.md 4-4)。

// SignDetached signs payload with privKey and returns a base64 (standard
// encoding) ASN.1 ECDSA signature.
//
// licensegen / bundlegen だけが呼ぶ。サーバは署名しない。
func SignDetached(privKey *ecdsa.PrivateKey, payload []byte) (string, error) {
	digest := sha256.Sum256(payload)
	r, s, err := ecdsa.Sign(rand.Reader, privKey, digest[:])
	if err != nil {
		return "", fmt.Errorf("signing failed: %w", err)
	}
	sigBytes, err := asn1.Marshal(ecdsaSignature{R: r, S: s})
	if err != nil {
		return "", fmt.Errorf("signature encoding failed: %w", err)
	}
	return base64.StdEncoding.EncodeToString(sigBytes), nil
}

// VerifyDetached checks a base64 ASN.1 ECDSA signature over payload against the
// vendor public key.
//
// 署名が空のときも**必ず失敗させる**。「署名が無い＝検証をとばす」にすると、
// 署名の追加が実質的に任意になり、攻撃者は署名ファイルを削るだけで検証を外せる。
func VerifyDetached(payload []byte, signatureB64 string) error {
	pub, err := loadVerifyKey()
	if err != nil {
		return fmt.Errorf("署名検証の鍵を読めません: %w", err)
	}
	return VerifyDetachedWith(pub, payload, signatureB64)
}

// VerifyDetachedWith is VerifyDetached against an explicit key.
//
// 鍵を差し替えられる形にしてあるのはテストのため。ベンダ鍵を書き換える API を
// 本番側に生やすと、その1関数が署名検証全体の抜け道になる——**検証を無効化できる
// 入口を増やさずに、同じ検証コードを別の鍵で通せる**ようにするのが狙い。
func VerifyDetachedWith(pub *ecdsa.PublicKey, payload []byte, signatureB64 string) error {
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
