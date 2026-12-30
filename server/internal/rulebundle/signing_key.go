package rulebundle

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
)

// RulesPublicKeyPEM は、ルールバンドルを検証する**専用の**公開鍵。
//
// 鍵は利用者が自分の機械で作り、公開鍵だけをここに埋め込みます
// （2026-10-20 に実施。P-256 / prime256v1）。この層は署名も鍵生成も
// しません（秘密鍵をサーバに置かない方針。台帳
// issue_signing_has_no_audit_trail）。**秘密鍵 rules-priv.pem は
// .gitignore に入れてあり、リポジトリにもサーバにもありません。**
//
// **更新物の鍵（agent/internal/vendorsig.VendorPublicKey）を流用しない。**
// あちらはエージェント更新のマニフェストを認証する鍵で、共用すると
// 「ルールを公開する権限」が「任意のバイナリに署名する権限」になります
// （docs/design/ルール配布設計.md 3-3、レビュー #1552 の指摘）。
//
// 入れ方:
//
//	openssl ecparam -name prime256v1 -genkey -noout -out rules-priv.pem
//	openssl ec -in rules-priv.pem -pubout -out rules-pub.pem
//	# rules-priv.pem は**サーバにもリポジトリにも置かない**
//	# rules-pub.pem の中身をこの定数に貼る
const RulesPublicKeyPEM = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEVyK+awU3l6F9gCzwfqcMLuE90dn5
qb4o1BZZLzQ/A38QvscIcmUL6I8VUx8y0JjtxKmF2HHiLkXPiIHGS+jfCg==
-----END PUBLIC KEY-----`

// ErrSigningKeyPending は、鍵がまだ無いことを表す。
//
// **配布の口は、この誤りを返している間はバンドルを配らない。** 署名を
// 検証できない配布は、9091 に届く者が検知ルールを差し替えられることを
// 意味します（台帳 issue_ingestion_9091_open_plaintext）。
var ErrSigningKeyPending = errors.New(
	"rulebundle: 署名鍵が未設定のため配布しません（RulesPublicKeyPEM が空）")

// SigningKeyReady reports whether the bundle can be distributed at all.
func SigningKeyReady() bool { return RulesPublicKeyPEM != "" }

// ParseRulesPublicKey reads the embedded rule-signing public key.
func ParseRulesPublicKey() (*ecdsa.PublicKey, error) {
	if !SigningKeyReady() {
		return nil, ErrSigningKeyPending
	}
	block, _ := pem.Decode([]byte(RulesPublicKeyPEM))
	if block == nil {
		return nil, errors.New("rulebundle: 公開鍵の PEM ブロックがありません")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("rulebundle: 公開鍵を解釈できません: %w", err)
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("rulebundle: 公開鍵が ECDSA ではありません")
	}
	return ec, nil
}
