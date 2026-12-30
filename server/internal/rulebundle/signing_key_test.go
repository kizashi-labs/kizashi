package rulebundle

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// 鍵が入っていること。
//
// **この検査は、鍵が消えたときに落ちる。** 鍵が空だと配布の口は
// ErrSigningKeyPending を返して何も配らないので、外形は「静かに
// 配布されない」になる —— 止まっていることが分かる手段が要る。
func TestSigningKeyIsPresent(t *testing.T) {
	if !SigningKeyReady() {
		t.Fatal("RulesPublicKeyPEM が空です。**配布は止まります**（ErrSigningKeyPending）。" +
			"鍵の入れ方は docs/design/ルール配布設計.md 3-3")
	}
	pub, err := parseRulesKey()
	if err != nil {
		t.Fatalf("埋め込んだ鍵を読めません: %v", err)
	}
	if pub.Curve != elliptic.P256() {
		t.Errorf("曲線が P-256 ではありません: %v", pub.Curve.Params().Name)
	}
}

// **更新物の鍵を流用していないこと。**
//
// vendorsig.VendorPublicKey はエージェント更新のマニフェストを認証する鍵。
// 共用すると、ルールを公開する権限が**任意のバイナリに署名する権限**に
// なる（docs/design/ルール配布設計.md 3-3、レビュー #1552 の指摘）。
//
// agent は別モジュールで import できないので、ソースから読んで比べる。
// 読めなかったら落とす —— **読めないまま「一致しなかった」と報告すると、
// 流用していても緑になる。**
func TestRulesKeyDiffersFromTheVendorKey(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	src, err := os.ReadFile(filepath.Join(root, "agent", "internal", "vendorsig", "verify.go"))
	if err != nil {
		t.Fatalf("vendorsig のソースを読めません（比較できないので落とします）: %v", err)
	}
	re := regexp.MustCompile(`(?s)-----BEGIN PUBLIC KEY-----.*?-----END PUBLIC KEY-----`)
	vendor := re.FindString(string(src))
	if vendor == "" {
		t.Fatal("vendorsig から公開鍵を取り出せません。**比較できないまま緑にしない**")
	}
	if normalizePEM(vendor) == normalizePEM(RulesPublicKeyPEM) {
		t.Error("**ルールの鍵が更新物の鍵と同じです。** ルールを公開する権限が、" +
			"任意のバイナリに署名する権限になります")
	}
}

// normalizePEM strips whitespace so formatting differences do not hide a match.
func normalizePEM(s string) string {
	return strings.Join(strings.Fields(s), "")
}

// parseRulesKey は埋め込んだ鍵を ECDSA 公開鍵として読む。
func parseRulesKey() (*ecdsa.PublicKey, error) { return ParseRulesPublicKey() }
