package envcheck

// **一対多の表を 2 つ、同じ FROM に LEFT JOIN しないこと。**
//
// `alerts` と `vulnerabilities` はどちらも端末に対して多なので、同じ
// `agent_id` で両方を LEFT JOIN すると掛け合わさり、端末ごとに
// 「アラート数 × 脆弱性数」の行が出る。被害は 2 つで、どちらも実測した
// （2026-11-12、検証 EC2）:
//
//	遅い —— 掛け算のまま走らせると **120 秒で打ち切り（完走しない）**。
//	        集計を分けると **107〜245ms**。実数は 1 台で
//	        alerts 682,078 × vulns 664 = 452,899,792 行、
//	        online 4 台の合計で 455,885,533 行。
//	        この 1 本（RiskActionMonitor、2 分ごと）が postgres の 1 コアを
//	        飽和させ、同時刻の /api/v1/ueba/summary が 7.4 秒 → 52.1 秒、
//	        /api/v1/alerts/stats が 1.0〜2.8 秒になっていた。
//
//	誤る —— COUNT(al.id) が相手の行数ぶん水増しされる。/risk-score の画面は
//	        クリティカルアラート 58 件を **38,512 件**（58 × 664）として
//	        出していた。リスクスコアも同じだけ大きく出るので、閾値を
//	        越えていない端末を**自動隔離しうる**。
//
// 直し方は決まっている: 端末ごとの集計を CTE で別々に済ませ、そのあとで
// 足す（`WITH alert_counts AS (… GROUP BY agent_id), vuln_counts AS (…)`）。
//
// この検査の限界: 見ているのは `LEFT JOIN alerts` と
// `LEFT JOIN vulnerabilities` が同じファイルに両方あることだけ。別の表の
// 組み合わせ（例: `events` と `alerts`）や、別名の付け方を変えた書き方は
// 通る。**形のゲートなので、意図ではなく書き方を見ている。**

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	leftJoinAlerts = regexp.MustCompile(`(?i)LEFT\s+JOIN\s+alerts\s`)
	leftJoinVulns  = regexp.MustCompile(`(?i)LEFT\s+JOIN\s+vulnerabilities\s`)
)

func TestAlertsAndVulnerabilitiesAreNotJoinedTogether(t *testing.T) {
	root := repoRootForDSNScan(t)

	var scanned int
	err := filepath.Walk(filepath.Join(root, "server", "internal"), func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		if strings.HasSuffix(path, "_test.go") {
			return nil
		}
		b, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		scanned++
		src := string(b)
		if leftJoinAlerts.MatchString(src) && leftJoinVulns.MatchString(src) {
			rel, _ := filepath.Rel(root, path)
			t.Errorf("%s が alerts と vulnerabilities を両方 LEFT JOIN しています。\n"+
				"  どちらも端末に対して多なので掛け合わさり、件数が相手の行数ぶん\n"+
				"  水増しされ、行数も掛け算になります（実測: 4.5 億行・120 秒で打ち切り）。\n"+
				"  端末ごとの集計を CTE で別々に済ませてから足してください。", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("server/internal を走査できません: %v", err)
	}

	// ★**走査した本数を確かめる。** 場所が変わって 0 本になると、この検査は
	// 「指摘なし」で緑になる（走査範囲がゲートそのもの）。
	if scanned < 200 {
		t.Fatalf("server/internal の .go を %d 本しか走査していません（200 本以上あるはず）。"+
			"検査の走査範囲が壊れています", scanned)
	}
}
