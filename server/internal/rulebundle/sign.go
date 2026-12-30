package rulebundle

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
)

// Sign returns the detached signature for a bundle.
//
// **署名するバイト列と配るバイト列は、同じ Marshal を通す。** 作り直すと
// 鍵の順や空白が変わり、検証だけが落ちる。
//
// 秘密鍵はこの関数の外（`edr-cli rules publish`）で読む。サーバのプロセスは
// 鍵を持たない（台帳 issue_signing_has_no_audit_trail）。
func Sign(b *Bundle, priv *ecdsa.PrivateKey) (raw []byte, signatureB64 string, err error) {
	raw, err = b.Marshal()
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(raw)
	r, s, err := ecdsa.Sign(rand.Reader, priv, sum[:])
	if err != nil {
		return nil, "", fmt.Errorf("rulebundle: 署名できません: %w", err)
	}
	der, err := asn1.Marshal(ecdsaSignature{R: r, S: s})
	if err != nil {
		return nil, "", fmt.Errorf("rulebundle: 署名を ASN.1 にできません: %w", err)
	}
	return raw, base64.StdEncoding.EncodeToString(der), nil
}
