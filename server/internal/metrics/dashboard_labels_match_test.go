package metrics

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Grafana が式に書いているラベルの値を、コードが実際に出すこと。
//
// **ここを外すとパネルが静かに空になる。** 実測 (2026-10-19):
// edr-security-ops.json は `severity="critical"` のように**語**で引いて
// いたのに、最初に書いた実装は `"1"`〜`"10"` の数字を出していた。
// 直したつもりで、グラフは空のままになるところだった。
// **空のグラフは「問題なし」と見分けがつかない。**
func TestDashboardSeverityLabelsExistInCode(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	path := filepath.Join(root, "deploy", "grafana", "dashboards", "edr-security-ops.json")

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("dashboard: %v", err)
	}
	var dash struct {
		Panels []struct {
			Title   string `json:"title"`
			Targets []struct {
				Expr string `json:"expr"`
			} `json:"targets"`
		} `json:"panels"`
	}
	if err := json.Unmarshal(raw, &dash); err != nil {
		t.Fatalf("dashboard JSON: %v", err)
	}

	known := map[string]bool{}
	for _, w := range SeverityWords {
		known[w] = true
	}

	labelRe := regexp.MustCompile(`edr_alerts_created_recent\{severity="([^"]+)"\}`)
	var checked int
	for _, p := range dash.Panels {
		for _, tg := range p.Targets {
			for _, m := range labelRe.FindAllStringSubmatch(tg.Expr, -1) {
				checked++
				if !known[m[1]] {
					t.Errorf("[%s] が severity=%q を引いているが、コードはその値を出さない。"+
						"出すのは %s。**パネルは静かに空になる。**",
						p.Title, m[1], strings.Join(SeverityWords[:], " / "))
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("edr_alerts_created_recent を引く式が 1 つも見つからない。" +
			"式かメトリクス名が変わったのに、この検査だけが古い前提のまま残っている")
	}
}
