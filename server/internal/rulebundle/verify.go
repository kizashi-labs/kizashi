package rulebundle

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
)

// ErrBadSignature は、バンドルの署名が合わないこと。
var ErrBadSignature = errors.New("rulebundle: 署名が合いません")

// ErrVersionMismatch は、署名は通ったが版が告げられたものと違うこと。
//
// **ハッシュは順序を表さない。** 署名が通るだけでは、過去の正しく署名
// されたバンドルを投げ返す再生を防げない（経路上の中継や配布ホストが
// 侵害された場合）。端末は「告げられた版」と一致することまで確かめる
// （docs/design/ルール配布設計.md 3-2、レビュー #1552 の指摘）。
var ErrVersionMismatch = errors.New("rulebundle: 告げられた版と中身の版が違います")

// ecdsaSignature is the ASN.1 structure an ECDSA signature marshals to.
type ecdsaSignature struct{ R, S *big.Int }

// Verify checks the detached signature and returns the parsed bundle.
//
// 形は更新物の配布（agent/internal/vendorsig.Verify）と同じ —— base64 の
// ASN.1 ECDSA 署名を SHA-256 ダイジェストに対して検証する。**鍵だけが違う。**
//
// expectVersion が空でなければ、**中身の版がそれと一致することまで**見る。
// 一致しなければ ErrVersionMismatch。空のときは版を照合しない（公開
// 直後の自己確認など、告げられた版がまだ無い場面のため）。
func Verify(raw []byte, signatureB64, expectVersion string) (*Bundle, error) {
	pub, err := ParseRulesPublicKey()
	if err != nil {
		return nil, err
	}
	if err := verifySignature(pub, raw, signatureB64); err != nil {
		return nil, err
	}

	var b Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, fmt.Errorf("rulebundle: バンドルを読めません: %w", err)
	}
	if b.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf("rulebundle: 知らない schema_version %d（こちらは %d）",
			b.SchemaVersion, SchemaVersion)
	}

	// **中身から版を計算し直す。** 署名された JSON の version 欄を
	// そのまま信じると、中身と版が食い違うバンドルを作れてしまう。
	computed, err := version(b.YARA)
	if err != nil {
		return nil, err
	}
	if computed != b.Version {
		return nil, fmt.Errorf("%w: 中身から計算した版 %s、名乗っている版 %s",
			ErrVersionMismatch, computed, b.Version)
	}
	if expectVersion != "" && b.Version != expectVersion {
		return nil, fmt.Errorf("%w: 告げられた版 %s、受け取った版 %s",
			ErrVersionMismatch, expectVersion, b.Version)
	}
	return &b, nil
}

// verifySignature checks a base64 ASN.1 ECDSA signature over payload.
func verifySignature(pub *ecdsa.PublicKey, payload []byte, signatureB64 string) error {
	sig, err := base64.StdEncoding.DecodeString(signatureB64)
	if err != nil {
		return fmt.Errorf("%w: base64 として読めません: %v", ErrBadSignature, err)
	}
	var parsed ecdsaSignature
	if _, err := asn1.Unmarshal(sig, &parsed); err != nil {
		return fmt.Errorf("%w: ASN.1 として読めません: %v", ErrBadSignature, err)
	}
	sum := sha256.Sum256(payload)
	if !ecdsa.Verify(pub, sum[:], parsed.R, parsed.S) {
		return ErrBadSignature
	}
	return nil
}
