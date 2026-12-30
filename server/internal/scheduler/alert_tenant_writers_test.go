package scheduler

import (
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// 端末の付いたアラートの書き手は、端末のテナントを tenant_id に書くこと（段階 0。
// docs/design/テナントごとの検知ルールとIOC設計.md）。検知エンジン・スケジューラ・修復は
// 'system' を名乗るので、tenant_id を書かないと列の DEFAULT が既定テナントを入れ、ほかの
// テナントの端末のアラートが既定テナントに入る。**DB の試験は TEST_DATABASE_URL 無しでは
// 飛ぶ**ので、INSERT の形はここで留める（注記では満たせないよう srcscan でコードだけを読む）。
//
// **名指しではなく internal/ 全体を見る。** 当初は書き手 3 つを名指ししていたが、それでは
// 新しい書き手が足されたときに何も言わない（段階 0 の残りの 10 か所がまさにそれだった）。
//
// 端末の付いた INSERT だけを見る。端末の無い運用上の警報（ライセンス期限など）は既定
// テナントのままと決めた（設計書 §4）。
func TestAgentAlertWritersSetAgentTenant(t *testing.T) {
	agentInsert := regexp.MustCompile(`(?s)INSERT INTO alerts\s*\(([^)]*\bagent_id\b[^)]*)\)`)
	tenantCol := regexp.MustCompile(`\btenant_id\b`)

	found := 0
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		code, err := srcscan.ReadCode(path)
		if err != nil {
			return err
		}
		for _, m := range agentInsert.FindAllStringSubmatch(code, -1) {
			found++
			if !tenantCol.MatchString(m[1]) {
				t.Errorf("%s: 端末の付いた alerts への INSERT が tenant_id を書いていません:\n  (%s)\n"+
					"store.AlertTenantFromAgentSQL で端末のテナントを書くこと", path, strings.Join(strings.Fields(m[1]), " "))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("internal/ を走査できません: %v", err)
	}
	// 2026-11-24 時点で 14 か所。大きく減ったら走査が壊れている（正規表現が当たらない）。
	if found < 10 {
		t.Fatalf("端末の付いた alerts への INSERT が %d か所しか見つかりません。走査が壊れています", found)
	}
}
