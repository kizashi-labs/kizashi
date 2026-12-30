package license

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"math/big"
)

// ─── 公開版向けの差し替え（scripts/public-snapshot/overlay） ──────────────
//
// 公開版は本流の detached.go（デタッチ署名の作成と検証）をそのまま同梱する
// （EXCLUDE.txt の `!server/internal/license/detached.go`）。エージェントの配布
// （internal/agentdist）と cmd/releasegen が配布マニフェストの署名に使うため。
// ここは detached.go が本流の signer.go に頼っている部分だけを置く。
//
// **検証鍵は持たない。** 本流の検証鍵はベンダの鍵で、公開版の利用者が自分で
// 組んだ配布物の署名とは関係が無い。鍵が無いときは検証を**必ず失敗させる**
// （「鍵が無い＝検証をとばす」にすると、署名が実質的に任意になる）。公開版は
// 端末の自動更新（update-check）を持たないので、これで止まる経路は無い。

// ecdsaSignature is the ASN.1 structure for an ECDSA signature.
type ecdsaSignature struct {
	R, S *big.Int
}

// loadVerifyKey は公開版では常に失敗する（上の説明）。
func loadVerifyKey() (*ecdsa.PublicKey, error) {
	return nil, errors.New("公開版は配布マニフェストの検証鍵を持ちません")
}

// GenerateKeyPair generates a new ECDSA P-256 keypair.
func GenerateKeyPair() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}
