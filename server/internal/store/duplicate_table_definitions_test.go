package store

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// 同じ表を `CREATE TABLE IF NOT EXISTS` で**別の形**に定義する migration が
// 2 本以上ある表を数えます。DB は要りません（ファイルだけを読みます）。
//
// どちらも「無ければ作る」なので、**先に成功した方が勝ちます**。番号順に
// 全部流せば小さい番号が勝つので普通は揃いますが、先の定義が落ちる順序や
// 失敗があると後の定義が勝ち、**列の形が変わります**。コードが読む綴りが
// 無ければ 42703 で、画面には 500 が出ます。
//
// 実測 (2026-10-19): `api_keys` がこれでした。048 は `users` への FK を
// 持つので users が無い順序で落ち、186 が 186 の形（`last_used_at` と
// `revoked` が無い）で作りました。`internal/store/api_keys.go` は 048 の
// 綴りだけを読むため、`TestAPIKeyCarriesItsOwnersTenant` と
// `TestAPIKeyWhoseOwnerHasNoTenantGetsNoTenant` が 42703 で落ちました。
// 208 は 048→186 の向きしか列を足さないので、208 を通しても直りません。
//
// ★ この検査はラチェットです。**新しい二重定義は赤**になり、既知の表が
// 揃ったら allowlist から消さないと赤になります（消し忘れた一覧が
// 「既知だから良い」として残り続けるのを防ぐため）。
//
// 直し方は `api_keys` が手本です:
//  1. 両方の定義を**同じ列**にする（後発には FK を付けない —— 先発が
//     落ちるのがその FK なので）
//  2. 新しい migration で、どちらの形で作られた既存 DB も同じ形へ収束させる
//     （`528_api_keys_converge_dual_definitions.sql`）
//
// 列の形が同じ重複（単に 2 回書いてある）は問題ではないので通します。
//
// 一覧と背景は docs/マイグレーションの二重定義.md。

// 既知の二重定義。**列の形が違う**ものだけが載ります。
// 揃えたらここから消すこと（消さないとこの検査が赤になります）。
var knownDivergentDuplicateTables = map[string]string{
	// ── 素の CREATE TABLE と IF NOT EXISTS の組（2026-10-21 に走査を広げて発見）──
	//
	// **この 5 つは「どちらが勝つか分からない」ではありません。** 素の
	// CREATE TABLE が先に走るので必ずそれが勝ち、後の IF NOT EXISTS は
	// 静かに何もしません。後にしか無い列のうち、別の migration が ALTER で
	// 足したものだけが実在します（実 DB に 539 本を流して確認）。
	"alert_comments": "001_init_schema.sql（素・勝ち）/ 058_alert_comments.sql。" +
		"書き手の綴りが user_id と author_id の 2 つ在る",
	"incidents":             "010_suppressions_incidents.sql（素・勝ち）/ 175_incidents.sql / 323",
	"notification_channels": "001_init_schema.sql（素・勝ち）/ 055_notification_channels.sql",
	"response_actions": "001_init_schema.sql（素・勝ち）/ 008_response_actions.sql。" +
		"**008 の status / triggered_by / triggered_at / completed_at / error は 1 つも実在しない**",
	"suppression_rules": "010_suppressions_incidents.sql（素・勝ち）/ 180_suppression_rules.sql。" +
		"有効フラグが is_active と enabled の 2 つ在る",
	"access_review_campaigns": "160_access_review.sql / 210_access_review.sql",
	"access_review_items":     "160_access_review.sql / 210_access_review.sql",
	"api_endpoints":           "124_api_security.sql / 168_api_security_monitoring.sql",
	"audit_logs":              "006_audit_log.sql / 173_audit_logs_enhance.sql",
	"compliance_scores":       "042_compliance_scores.sql / 081_compliance_scores.sql",
	"deception_events":        "116_deception_traps.sql / 165_deception_technology.sql",
	"email_security_events":   "094_email_security.sql / 170_email_security.sql",
	"incident_playbooks":      "086_incident_playbooks.sql / 162_incident_playbooks.sql",
	"live_response_commands":  "017_live_response.sql / 059_live_response_commands.sql",
	"pentest_engagements":     "115_pentest_findings.sql / 263_pentest.sql",
	"pentest_findings":        "115_pentest_findings.sql / 263_pentest.sql",
	"playbook_executions":     "086_incident_playbooks.sql / 162_incident_playbooks.sql",
	"user_sessions":           "031_sessions.sql / 078_sessions.sql",
	"yara_rules":              "041_yara_rules.sql / 085_yara_rules.sql / 174_yara_rules.sql",
}

type tableDefinition struct {
	file string
	cols map[string]bool
	// ifNotExists は `IF NOT EXISTS` 付きで書かれているか。
	// false（素の CREATE TABLE）が 1 本でもあれば、**それが必ず勝ちます**。
	ifNotExists bool
}

func TestNoNewDivergentDuplicateTableDefinitions(t *testing.T) {
	defs := collectTableDefinitions(t)
	// **走査が届いていることを確かめる。** 正規表現を狭めたり書式が変われば、
	// 見つからないものは「無い」ではなく「見えていない」になります —— 実際、
	// 素の CREATE TABLE を見ていなかったあいだ、5 表が allowlist に無いまま
	// 緑でした（2026-10-21）。床は実測より十分下に置きます。
	if n := len(defs); n < 300 {
		t.Fatalf("migration から見つけた表が %d 個しかありません（実測 390 超）。"+
			"**走査が届いていない緑**です。dupCreateTableRe を確かめてください", n)
	}
	var plain int
	for _, lst := range defs {
		for _, d := range lst {
			if !d.ifNotExists {
				plain++
			}
		}
	}
	if plain == 0 {
		t.Fatal("素の `CREATE TABLE`（IF NOT EXISTS 無し）を 1 本も見ていません。" +
			"**001_init_schema.sql の定義が走査から抜けています**")
	}

	divergent := map[string][]tableDefinition{}
	converged := []string{}
	for table, lst := range defs {
		if len(lst) < 2 {
			continue
		}
		same := true
		for _, d := range lst[1:] {
			if !sameColumnSet(lst[0].cols, d.cols) {
				same = false
				break
			}
		}
		if same {
			converged = append(converged, table)
		} else {
			divergent[table] = lst
		}
	}

	// 1. 新しい二重定義（allowlist に無いもの）は赤。
	var unexpected []string
	for table, lst := range divergent {
		if _, known := knownDivergentDuplicateTables[table]; known {
			continue
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%s:", table)
		all := map[string]bool{}
		for _, d := range lst {
			for c := range d.cols {
				all[c] = true
			}
		}
		for _, d := range lst {
			var missing []string
			for c := range all {
				if !d.cols[c] {
					missing = append(missing, c)
				}
			}
			sort.Strings(missing)
			fmt.Fprintf(&b, "\n    %s に無い列: %v", d.file, missing)
		}
		unexpected = append(unexpected, b.String())
	}
	sort.Strings(unexpected)
	if len(unexpected) > 0 {
		t.Errorf("同じ表を別の形に作る migration が新しく増えました。\n"+
			"どちらも CREATE TABLE IF NOT EXISTS なら、**先に成功した方が勝ちます** ——\n"+
			"先の定義が落ちる順序では後の形になり、コードが読む列が無ければ 42703 です。\n"+
			"**片方が素の CREATE TABLE なら、話はもっと単純で悪い** —— 素のほうが"+
			"必ず勝ち、IF NOT EXISTS のほうは静かに何もしません。後にしか無い列は"+
			"**存在しないまま migration は成功して記録されます**。\n"+
			"両方の定義を同じ列に揃えてください（手本: 048/186/528 の api_keys）。\n\n%s",
			strings.Join(unexpected, "\n"))
	}

	// 2. allowlist に載っているのに揃っている／もう重複でないものも赤。
	//    一覧が腐らないようにするため。
	for table, where := range knownDivergentDuplicateTables {
		lst, ok := defs[table]
		switch {
		case !ok || len(lst) < 2:
			t.Errorf("%s は allowlist に載っていますが、もう二重定義ではありません（%s）。"+
				"knownDivergentDuplicateTables から消してください。", table, where)
		case divergent[table] == nil:
			t.Errorf("%s は allowlist に載っていますが、列の形は揃っています（%s）。"+
				"knownDivergentDuplicateTables から消してください。", table, where)
		}
	}

	t.Logf("重複定義: 形が揃っているもの %d 表 %v / 揃っていないもの %d 表（既知 %d）",
		len(converged), sortedStrings(converged), len(divergent), len(knownDivergentDuplicateTables))
}

// api_keys は 048 / 186 / 528 の三点で揃えたので、**揃った状態である**こと。
// 片方だけに列を足すと元の障害に戻るため、個別に測ります。
func TestAPIKeysDuplicateDefinitionsAgree(t *testing.T) {
	defs := collectTableDefinitions(t)
	lst := defs["api_keys"]
	if len(lst) < 2 {
		t.Skipf("api_keys の定義が %d 本しかありません（重複が解消されたなら、この検査は不要です）", len(lst))
	}
	for _, d := range lst[1:] {
		if sameColumnSet(lst[0].cols, d.cols) {
			continue
		}
		var onlyFirst, onlyOther []string
		for c := range lst[0].cols {
			if !d.cols[c] {
				onlyFirst = append(onlyFirst, c)
			}
		}
		for c := range d.cols {
			if !lst[0].cols[c] {
				onlyOther = append(onlyOther, c)
			}
		}
		sort.Strings(onlyFirst)
		sort.Strings(onlyOther)
		t.Errorf("api_keys の定義が %s と %s で違います。\n"+
			"  %s にしか無い列: %v\n  %s にしか無い列: %v\n"+
			"どちらが勝つかは migration の成否で決まるので、**両方に同じ列**が必要です。"+
			"528_api_keys_converge_dual_definitions.sql にも同じ列を足してください。",
			lst[0].file, d.file, lst[0].file, onlyFirst, d.file, onlyOther)
	}
}

// store が読む綴りが 528 の収束 migration に揃っていること。
// 列を足したときに 528 への追記を忘れるのを防ぎます。
func TestConvergenceMigrationCoversBothSpellings(t *testing.T) {
	path := filepath.Join("..", "..", "migrations",
		"528_api_keys_converge_dual_definitions.sql")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("528 を読めません: %v", err)
	}
	sql := srcscan.Code(b)
	// store (048 の綴り) と manager / rotator (186 の綴り) の両方。
	for _, col := range []string{
		"last_used_at", "revoked", // internal/store/api_keys.go
		"last_used", "enabled", "role", "disabled_reason", // internal/apikeys, internal/scheduler
	} {
		if !strings.Contains(sql, "ADD COLUMN IF NOT EXISTS "+col+" ") &&
			!strings.Contains(sql, "ADD COLUMN IF NOT EXISTS "+col+"\t") {
			t.Errorf("528 が %s を足していません（%s が勝った DB ではこの列が無く、42703 になります）", col, col)
		}
	}
	if !strings.Contains(sql, "trg_api_keys_sync_dual_spellings") {
		t.Error("528 が revoked/enabled・last_used_at/last_used を同期するトリガを張っていません")
	}
}

// ── 読み取り ────────────────────────────────────────────────────────────

// **素の `CREATE TABLE` も数える。**
//
// 以前はここが `IF NOT EXISTS` を必須にしており、`001_init_schema.sql` の
// ように素の `CREATE TABLE` で書かれた定義が**走査から丸ごと抜けていました**。
// 2026-10-21 の実測で、素と `IF NOT EXISTS` の両方で定義されている表が 5 つ
// 見つかり、**そのどれも allowlist に無いのに検査は緑**でした。
//
// この組み合わせは「どちらが勝つか分からない」より**たちが悪い**: 素の
// `CREATE TABLE` が先に走れば必ずそれが勝ち、後の `IF NOT EXISTS` は静かに
// 何もしません。後の定義にしか無い列は存在しないまま、migration は成功して
// 記録されます（`response_actions` の 008 がこれで、`status` /
// `triggered_by` / `triggered_at` / `completed_at` / `error` は 1 つも
// 実在しません —— 実 DB で確認済み）。
var dupCreateTableRe = regexp.MustCompile(
	`(?is)CREATE\s+TABLE\s+(IF\s+NOT\s+EXISTS\s+)?"?([a-zA-Z_][a-zA-Z0-9_]*)"?\s*\(`)

func collectTableDefinitions(t *testing.T) map[string][]tableDefinition {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "..", "migrations", "*.sql"))
	if err != nil {
		t.Fatalf("migrations を読めません: %v", err)
	}
	if len(files) == 0 {
		t.Fatal("migrations/*.sql が 0 件です（この検査は走っていません）")
	}
	sort.Strings(files)

	defs := map[string][]tableDefinition{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("%s を読めません: %v", f, err)
		}
		// ★ コメントを落としてから探す。落とさないと、323 のように
		// 「`CREATE TABLE IF NOT EXISTS incidents (…)` は no-op だった」と
		// **説明している註**を定義として数えてしまう。
		src := stripCommentsForDupScan(string(b))
		for _, m := range dupCreateTableRe.FindAllStringSubmatchIndex(src, -1) {
			body, ok := balancedBody(src, m[1]-1)
			if !ok {
				continue
			}
			name := strings.ToLower(src[m[4]:m[5]])
			defs[name] = append(defs[name], tableDefinition{
				file:        filepath.Base(f),
				cols:        columnNames(body),
				ifNotExists: m[2] >= 0,
			})
		}
	}
	return defs
}

// stripCommentsForDupScan は `/* */` ブロックコメントを落としてから、
// この package の `stripSQLComments`（`--` 行コメント）に渡します。
//
// ★ 落とさないと、323 のように「`CREATE TABLE IF NOT EXISTS incidents (…)` は
// no-op だった」と**説明している註**を定義として数えてしまいます。
func stripCommentsForDupScan(src string) string {
	var b strings.Builder
	for i := 0; i < len(src); {
		if strings.HasPrefix(src[i:], "/*") {
			j := strings.Index(src[i:], "*/")
			if j < 0 {
				break
			}
			b.WriteByte(' ')
			i += j + 2
			continue
		}
		b.WriteByte(src[i])
		i++
	}
	return stripSQLComments(b.String())
}

// balancedBody は open（'(' の位置）に対応する ')' までの中身を返します。
func balancedBody(src string, open int) (string, bool) {
	if open < 0 || open >= len(src) || src[open] != '(' {
		return "", false
	}
	depth := 0
	for i := open; i < len(src); i++ {
		switch src[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return src[open+1 : i], true
			}
		}
	}
	return "", false
}

var notAColumn = map[string]bool{
	"primary": true, "foreign": true, "unique": true, "check": true,
	"constraint": true, "exclude": true, "like": true,
}

func columnNames(body string) map[string]bool {
	cols := map[string]bool{}
	depth := 0
	cur := strings.Builder{}
	flush := func() {
		f := strings.Fields(strings.TrimSpace(cur.String()))
		cur.Reset()
		if len(f) == 0 {
			return
		}
		name := strings.ToLower(strings.Trim(f[0], `"`))
		if notAColumn[name] {
			return
		}
		cols[name] = true
	}
	for i := 0; i < len(body); i++ {
		switch body[i] {
		case '(':
			depth++
			cur.WriteByte(body[i])
		case ')':
			depth--
			cur.WriteByte(body[i])
		case ',':
			if depth == 0 {
				flush()
			} else {
				cur.WriteByte(body[i])
			}
		default:
			cur.WriteByte(body[i])
		}
	}
	flush()
	return cols
}

func sameColumnSet(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

func sortedStrings(s []string) []string {
	out := append([]string(nil), s...)
	sort.Strings(out)
	return out
}
