package updater

import (
	"strings"
	"testing"
	"time"
)

func at(s string) *time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return &t
}

var now = time.Date(2026, 9, 16, 0, 0, 0, 0, time.UTC)

// **これがこの機能の理由そのもの。** 攻撃者は鍵を盗む必要がない —— 一度公開された
// 正規署名済みの一式を取っておいて再生するだけで、既知の脆弱性を持つ版へ戻せる。
func TestAnOldSignedManifestIsRefusedEvenThoughItsSignatureIsGenuine(t *testing.T) {
	m := &ReleaseManifest{Version: "1.4.2"} // 過去に正規署名された版
	err := checkNotADowngrade(m, "1.4.13", now)
	if err == nil {
		t.Fatal("旧版のマニフェストが通った。再生攻撃が成立する")
	}
	if !strings.Contains(err.Error(), "降格を許可していません") {
		t.Fatalf("理由が運用者に伝わらない: %v", err)
	}
}

func TestSameAndNewerVersionsPass(t *testing.T) {
	for _, v := range []string{"1.4.13", "1.4.14", "1.5.0", "2.0.0", "v1.4.14"} {
		if err := checkNotADowngrade(&ReleaseManifest{Version: v}, "1.4.13", now); err != nil {
			t.Errorf("%s が拒否された: %v", v, err)
		}
	}
}

// 版の比較が文字列比較だと 1.4.2 > 1.4.13 になる。実際に検証機で広告されていたのが
// 1.4.13 で、取り違えやすい例として出てきた組み合わせなので固定しておく。
func TestVersionsAreComparedNumericallyNotLexically(t *testing.T) {
	if err := checkNotADowngrade(&ReleaseManifest{Version: "1.4.2"}, "1.4.13", now); err == nil {
		t.Fatal("1.4.2 が 1.4.13 より新しいと判定された（文字列比較になっている）")
	}
	if err := checkNotADowngrade(&ReleaseManifest{Version: "1.4.13"}, "1.4.2", now); err != nil {
		t.Fatalf("1.4.13 への更新が降格と判定された: %v", err)
	}
}

func TestDowngradeIsAllowedWithAnUnexpiredPermission(t *testing.T) {
	m := &ReleaseManifest{
		Version:           "1.4.2",
		AllowDowngrade:    true,
		DowngradeNotAfter: at("2026-09-30T00:00:00Z"),
	}
	if err := checkNotADowngrade(m, "1.4.13", now); err != nil {
		t.Fatalf("正当なロールバックが通らない: %v", err)
	}
}

// 降格許可そのものの再生を、期限で有限の窓に閉じ込める。
func TestAnExpiredDowngradePermissionIsRefused(t *testing.T) {
	m := &ReleaseManifest{
		Version:           "1.4.2",
		AllowDowngrade:    true,
		DowngradeNotAfter: at("2026-09-01T00:00:00Z"),
	}
	err := checkNotADowngrade(m, "1.4.13", now)
	if err == nil {
		t.Fatal("失効した降格許可が通った。一度出した許可が永久の鍵になる")
	}
	if !strings.Contains(err.Error(), "失効") {
		t.Fatalf("失効だと分かる文言が無い: %v", err)
	}
}

// 期限なしの降格許可を許すと、それは失効しない再生用の鍵になる。
func TestADowngradePermissionWithoutAnExpiryIsRefused(t *testing.T) {
	m := &ReleaseManifest{Version: "1.4.2", AllowDowngrade: true}
	err := checkNotADowngrade(m, "1.4.13", now)
	if err == nil {
		t.Fatal("期限のない降格許可が通った")
	}
	if !strings.Contains(err.Error(), "期限がありません") {
		t.Fatalf("理由が伝わらない: %v", err)
	}
}

// 自分の版は攻撃者が選べる値ではないので、読めないときは通す（dev ビルドが
// 更新できなくなる方が困る）。マニフェスト側は攻撃者が選べるので止める。
func TestAnUnparsableCurrentVersionPassesButAnUnparsableManifestVersionDoesNot(t *testing.T) {
	if err := checkNotADowngrade(&ReleaseManifest{Version: "1.4.13"}, "dev", now); err != nil {
		t.Fatalf("dev ビルドが更新できない: %v", err)
	}
	if err := checkNotADowngrade(&ReleaseManifest{Version: "latest"}, "1.4.13", now); err == nil {
		t.Fatal("解釈できない版のマニフェストが通った")
	}
}
