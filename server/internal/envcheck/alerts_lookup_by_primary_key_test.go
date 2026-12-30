package envcheck

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// **alerts を ID で引くときは、列を `::text` にして比べないこと。**
//
//	WHERE a.id::text = $1      主キーの索引が使えない。alerts を毎回全部読む
//	WHERE a.id = $1::uuid      主キーで 1 行を引く
//
// 実測 (2026-12-08、検証 EC2・alerts 79 万行): `NotificationTenantOf` の形は
// Parallel Seq Scan で 0.69〜0.84s・約 16 万バッファ。uuid で比べると
// 0.197ms・9 バッファだった。この関数は api と detection の通知ディスパッチャ・
// SIEM 転送・webhook から**アラートごとに**呼ばれ、`RouteFacts` と合わせて
// DB のヒープ読み込みの大半を占めていた（台帳 P4-39）。
//
// 呼び出し側は、UUID として読めない値を `uuid.Parse` で先に弾くこと
// （`$1::uuid` は読めない値でエラーになる。以前の 0 行と振る舞いが変わる）。
//
// ★走査は `srcscan.SQLStrings` で、**文字列の連結を 1 つの SQL として**見る。
// 注記は見ない（Go の文字列リテラルだけを取り出すので、注記に同じ形を書いても
// 違反にも合格にもならない）。

var (
	// 駆動表が alerts（別名つきも）。`FROM alerts a` / `UPDATE alerts` / `JOIN alerts AS x`
	alertsTable = regexp.MustCompile(`(?i)\b(?:FROM|UPDATE|JOIN)\s+alerts\b(?:\s+(?:AS\s+)?([a-z_][a-z0-9_]*))?`)
	// `<別名>.id::text = $N` または素の `id::text = $N`
	idTextEqParam = regexp.MustCompile(`(?i)(?:\b([a-z_][a-z0-9_]*)\.|[^.\w])id::text\s*=\s*\$\d`)
)

// sqlKeywordsNotAlias は、`FROM alerts` の直後に来ても別名ではない語。
var sqlKeywordsNotAlias = map[string]bool{
	"where": true, "set": true, "left": true, "right": true, "inner": true, "join": true,
	"on": true, "group": true, "order": true, "limit": true, "union": true, "returning": true,
	"full": true, "cross": true, "natural": true, "offset": true, "for": true, "having": true,
}

// alertsIDTextLookups は、SQL の中で alerts の id を `::text` で比べている箇所を返す。
//
// 別名の付かない `id::text` は、**その文の駆動表が alerts だけ**のときに数える
// （`JOIN` で他の表の `id::text` と混ざる文は、別名で判定する）。
func alertsIDTextLookups(sql string) []string {
	ms := alertsTable.FindAllStringSubmatch(sql, -1)
	if len(ms) == 0 {
		return nil
	}
	aliases := map[string]bool{"alerts": true}
	for _, m := range ms {
		if a := strings.ToLower(m[1]); a != "" && !sqlKeywordsNotAlias[a] {
			aliases[a] = true
		}
	}
	joins := regexp.MustCompile(`(?i)\bJOIN\b`).MatchString(sql)

	var out []string
	for _, m := range idTextEqParam.FindAllStringSubmatch(sql, -1) {
		alias := strings.ToLower(m[1])
		switch {
		case alias != "" && aliases[alias]:
			out = append(out, strings.TrimSpace(m[0]))
		case alias == "" && !joins:
			out = append(out, strings.TrimSpace(m[0]))
		}
	}
	return out
}

func TestAlertsAreLookedUpByPrimaryKey(t *testing.T) {
	root := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("server/ の根が見つからない: %v", err)
	}

	var bad []string
	var scanned, sqlSeen int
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
			return readErr
		}
		scanned++
		texts, perr := srcscan.SQLStrings(path, b, nil)
		if perr != nil {
			return perr
		}
		rel := filepath.ToSlash(mustRel(root, path))
		for _, q := range texts {
			if !alertsTable.MatchString(q.Text) {
				continue
			}
			sqlSeen++
			for _, hit := range alertsIDTextLookups(q.Text) {
				bad = append(bad, rel+":"+strconv.Itoa(q.Line)+"  "+hit)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// 0 件は緑ではない。走査範囲が壊れていても 0 件になる。
	if scanned < 100 || sqlSeen < 50 {
		t.Fatalf("走査が少なすぎる（Go %d 本・alerts の SQL %d 文）。走査範囲が壊れている", scanned, sqlSeen)
	}
	t.Logf("Go %d 本・alerts を引く SQL %d 文を見た", scanned, sqlSeen)
	if len(bad) > 0 {
		t.Errorf("alerts を `id::text = $N` で引いている箇所があります。主キーの索引が使えず、"+
			"alerts を毎回全部読みます（台帳 P4-39。検証 EC2 で 1 回 0.7s・16 万バッファ）。\n"+
			"`id = $N::uuid` に書き、UUID として読めない値は Go 側で `uuid.Parse` を通して先に返してください。\n  %s",
			strings.Join(bad, "\n  "))
	}
}

// 判定そのものの試験。**直した形を違反と言わず、直す前の形を必ず捕まえること。**
func TestAlertsIDTextLookupsClassifier(t *testing.T) {
	cases := []struct {
		name string
		sql  string
		want int
	}{
		{"直す前の NotificationTenantOf", `SELECT COALESCE(ag.tenant_id::text, a.tenant_id::text, '')
			  FROM alerts a LEFT JOIN agents ag ON ag.id = a.agent_id
			 WHERE a.id::text = $1`, 1},
		{"直した NotificationTenantOf", `SELECT COALESCE(ag.tenant_id::text, a.tenant_id::text, '')
			  FROM alerts a LEFT JOIN agents ag ON ag.id = a.agent_id
			 WHERE a.id = $1::uuid`, 0},
		{"別名なしの EXISTS", `SELECT EXISTS(SELECT 1 FROM alerts WHERE id::text = $1 AND tenant_id::text = $2)`, 1},
		{"別名なしの UPDATE", `UPDATE alerts SET mitre_technique = $1 WHERE id::text = $2`, 1},
		{"AS つきの別名", `SELECT 1 FROM alerts AS al WHERE al.id::text = $1`, 1},
		{"JOIN 先の表の id::text は数えない", `SELECT 1 FROM alerts a JOIN rules r ON r.id = a.rule_id WHERE r.id::text = $1`, 0},
		{"結合の右辺の id::text（定数比較でない）は数えない", `SELECT 1 FROM alerts a LEFT JOIN custom_alert_rules car ON a.rule_key = 'custom:' || car.id::text WHERE a.id = $1`, 0},
		{"SELECT 句の id::text は数えない", `SELECT id::text, title FROM alerts WHERE created_at > $1`, 0},
		{"alerts でない表", `SELECT 1 FROM incidents WHERE id::text = $1`, 0},
		{"tenant_id::text は対象外（主キーではない）", `SELECT 1 FROM alerts WHERE id = $1 AND tenant_id::text = $2`, 0},
	}
	for _, c := range cases {
		if got := len(alertsIDTextLookups(c.sql)); got != c.want {
			t.Errorf("%s: %d 件（期待 %d）\n%s", c.name, got, c.want, c.sql)
		}
	}
}
