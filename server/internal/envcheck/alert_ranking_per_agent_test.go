package envcheck

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// **端末を件数で並べる「上位 N 端末」は、時間の窓か退役端末の述語を持つこと。**
//
// ★**どちらか一方でよい。** 守り方が 2 通りあるからである。
//
//	時間の窓   `created_at > NOW() - INTERVAL '7 days'`
//	           退役端末は応答を絶つので、窓が過ぎれば自然に出なくなる
//	述語       `agentstatus.AlertNotOfGoneAgentSQL`
//	           窓が無い（全期間の）並びでは、これしか効かない
//
// ★**窓が無いものを「窓で守られている」と書いた。** P4-36 に「5 か所すべてが
// 直近 7 日の上位 N 端末」「影響は最大 7 日、自然に消える」と書いたが、
// `metrics_api_handler.go` の `TopAgents` には**時間の窓が無かった**。
// 関数名と注記から推論して、クエリを読んでいなかった（「推論を実測と書く」）。
// Codex のレビュー指摘（#2075 P2）で分かった。
//
// 実測 (2026-11-23、検証 EC2): `TopAgents` の上位 10 行のうち **6 行が退役端末**で、
// 2 位が 71,604 件の退役行だった。同じホスト名が 3 回出ていた。
// ★`status` を見ないので、**アラートを `auto_resolved` に変えても消えない。**
//
// 台帳は docs/debt/P4.md の P4-36。
const rankingFloor = 2

var (
	// `alerts` を端末ごとに集めている
	groupsByAgent = regexp.MustCompile(`(?is)GROUP\s+BY[^;]{0,120}agent_id`)
	// 件数で並べている（＝「上位 N 端末」の形）
	ordersByCount = regexp.MustCompile(`(?is)ORDER\s+BY[^;]{0,120}(cnt|count|alert_count|n)\b[^;]{0,40}DESC`)
	// 時間の窓がある
	hasTimeWindow = regexp.MustCompile(`(?is)(created_at|"time")\s*>=?\s*(NOW\(\)|\$|CURRENT_)`)
)

// excludesGoneAgents — 退役端末を除いているか。**綴りを 1 つに決め打ちしない。**
//
// ★**実際に 2 通りある。** `AlertNotOfGoneAgentSQL` だけを見ていたので、
// UEBA の経路（`WHERE a.status NOT IN ('offline', ` + agentstatus.GoneSQL + `)`）を
// **「窓で守る」に分類していた。** Codex のレビュー指摘（#2075 P3）。
//
// ★**分類が違うだけでは済まない。** UEBA から窓を外すと、述語が守っているのに
// 「無防備」と出て**偽の赤になる**。
//
//	alerts 側   `agentstatus.AlertNotOfGoneAgentSQL`（NOT EXISTS 形。別名 al）
//	agents 側   `<別名>.status NOT IN (… agentstatus.GoneSQL …)`（駆動表が agents）
func excludesGoneAgents(q srcscan.SQLText, sql string) bool {
	if q.UsesIdent("agentstatus.AlertNotOfGoneAgentSQL") {
		return true
	}
	// `agents` 側の語彙。**status の比較に使われていること**まで見る ——
	// 定数の名前だけでは「どの表の status か」を言えない。
	for _, name := range []string{"agentstatus.GoneSQL", "agentstatus.NotGoneSQL", "agentstatus.RetiredSQL"} {
		if q.UsesIdent(name) && goneStatusCompare.MatchString(sql) {
			return true
		}
	}
	return false
}

// `status NOT IN (…'deleted'…)` / `status = 'online'` の形。値に展開済みの
// テキストを見る（`goneSQLConsts` が語彙を値にしている）。
var goneStatusCompare = regexp.MustCompile(`(?i)status\s*(NOT\s+IN\s*\([^)]*'deleted'|=\s*'online')`)

func TestPerAgentAlertRankingsAreBounded(t *testing.T) {
	root := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("server/ の根が見つからない: %v", err)
	}
	consts := goneSQLConsts()

	var byWindow, byPredicate, withheld, bad []string
	var scanned int

	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".claude", "node_modules", "vendor", "testdata", "migrations":
				return filepath.SkipDir
			}
			return nil
		}
		n := d.Name()
		if !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
			return nil
		}
		// #nosec G304 -- 走査対象はこのリポジトリ内のソース（検査から呼ぶ）
		b, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil
		}
		rel := filepath.ToSlash(mustRel(root, path))
		scanned++

		texts, perr := srcscan.SQLStrings(path, b, consts)
		if perr != nil {
			return perr
		}
		for _, q := range texts {
			sql := sqlComment.ReplaceAllString(q.Text, " ")
			if !fromAlerts.MatchString(sql) || !countCall.MatchString(sql) {
				continue
			}
			if !groupsByAgent.MatchString(sql) || !ordersByCount.MatchString(sql) {
				continue // 端末ごとの「並び」ではない
			}
			where := fmt.Sprintf("%s:%d", rel, q.Line)
			switch {
			case excludesGoneAgents(q, sql):
				byPredicate = append(byPredicate, where)
			case hasTimeWindow.MatchString(sql):
				byWindow = append(byWindow, where)
			case q.HasUnknown:
				// ★**連結に未知の部分がある。判定を保留する**（違反と言わない）。
				//
				// ★**件数を窓と混ぜない。** 混ぜると「窓で守る 4 件」に見えるが、
				// 実際には**守りが効いていない 1 件**が入っている。`ueba_handler.go` は
				// `+uebaNetworkCountSQL(plan)+`（関数呼び出し）を含むので**常に保留**で、
				// このゲートからは違反として挙げられない。守りは別（述語）が持つ。
				withheld = append(withheld, where)
			default:
				bad = append(bad, where+"\n      "+oneLine(sql))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("走査できない: %v", err)
	}
	if scanned == 0 {
		t.Fatal("1 本も走査していない。走査範囲が壊れている（0 件は緑ではない）")
	}

	t.Logf("走査 %d ファイル / 端末ごとの並び: 窓で守る %d 件・述語で守る %d 件・★判定保留 %d 件・無防備 %d 件",
		scanned, len(byWindow), len(byPredicate), len(withheld), len(bad))
	for _, w := range withheld {
		t.Logf("  ★保留（連結に未知の部分。このゲートでは守れない）: %s", w)
	}
	for _, w := range byWindow {
		t.Logf("  窓: %s", w)
	}
	for _, p := range byPredicate {
		t.Logf("  述語: %s", p)
	}

	if total := len(byWindow) + len(byPredicate) + len(withheld) + len(bad); total < rankingFloor {
		t.Errorf("端末ごとの並びが %d 件しか見つかりません（下限 %d）。"+
			"**走査の形が壊れると「違反 0 件」で緑になります。**",
			total, rankingFloor)
	}
	if len(bad) > 0 {
		t.Errorf("端末を件数で並べる %d 件が、時間の窓も退役端末の述語も持っていません。\n"+
			"**全期間の並びでは、再登録で割れた古い行が数万件を抱えたまま永久に上位に残ります**"+
			"（実測 2026-11-23: 上位 10 行のうち 6 行が退役端末、2 位が 71,604 件の退役行）。\n"+
			"★`status` を見ないので、アラートを `auto_resolved` に変えても消えません。\n"+
			"時間の窓を入れるか、`FROM alerts al` にして"+
			" `agentstatus.AlertNotOfGoneAgentSQL` を足してください。\n  %s",
			len(bad), strings.Join(bad, "\n  "))
	}
}
