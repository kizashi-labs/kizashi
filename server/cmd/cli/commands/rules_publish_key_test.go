package commands

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/edr-platform/server/internal/rulebundle"
)

// 取り違えた鍵（更新物の鍵など）では署名の前に断ること（台帳 P4-21、2026-12-04）。
func TestCheckRulesKeyRefusesAForeignKey(t *testing.T) {
	rulesKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	if err := checkRulesKey(other, &rulesKey.PublicKey); err == nil {
		t.Fatal("**別の鍵で署名させようとしました。** 書き出しは成功し、端末は全部捨てます")
	}
	if err := checkRulesKey(rulesKey, &rulesKey.PublicKey); err != nil {
		t.Fatalf("対になる鍵を断りました: %v", err)
	}
}

// 埋め込みの検証鍵は読めること（checkRulesKey の相手が本物であること）。
func TestRulesPublicKeyIsTheComparisonTarget(t *testing.T) {
	pub, err := rulebundle.ParseRulesPublicKey()
	if err != nil {
		t.Fatalf("埋め込みの検証鍵を読めません: %v", err)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err := checkRulesKey(k, pub); err == nil {
		t.Fatal("無関係の鍵が本物の検証鍵と対になると判定しました")
	}
}
