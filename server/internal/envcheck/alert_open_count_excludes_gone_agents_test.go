package envcheck

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/agentstatus"
	"github.com/edr-platform/server/internal/alertstatus"
	"github.com/edr-platform/server/internal/srcscan"
)

// **`alerts` の「いまの未対応」を数えるクエリは、退役端末を除くこと。**
//
// `#2040` は `ListAlerts`（一覧・件数）と `AlertStats`（集計）から退役端末を
// 除いた。実測 (2026-11-20、検証 EC2): 退役端末 6 台に紐づく open が
// **11,463 件**あり、全部が画面の「未対応」に数えられていた（2026-11-22 の
// 再測では 10,002 件）。
//
// ★**ところが `alerts` を数えている箇所は 149 件ある。** 片側だけ直すと、
// 画面ごとに未対応の数が食い違う。`agentstatus.NotGoneSQL` の注記が記録して
// いる事故（「一覧には 9 台しかいないのに総数が 11 台」、21 箇所が数え続けて
// いた）と**同じ構図を、alerts 側で作った。** 台帳は docs/debt/P4.md の P4-34。
//
// ★**この検査は一覧を持たない。** 除外したい箇所は**その場に理由を書く**
// （`// 退役端末を含める理由: …`）。ゲートの中の一覧は、次の人が理由なしで
// 1 行足せる抜け道になる —— `// #nosec G302 -- 理由` と同じ作法にしてある。
//
// ★**2026-11-22: 正規表現での走査をやめ、AST（`srcscan.SQLStrings`）に移した。**
// 以前はバックティックの連なりを正規表現で拾っていたので、**連結の途中に
// 関数呼び出しが挟まるとクエリの後半が 1 文字も見えなかった**
// （`+uebaNetworkCountSQL(plan)+`）。「違反 0 件」と「検査した結果 0 件」が
// 区別できない形だった。AST なら知らない部分に `srcscan.Unknown` の印が残り、
// **判定を保留して件数を出せる。** 経緯は P4-35。
const goneExemptMarker = "退役端末を含める理由:"

// 除外の上限。**上げないこと。** 上げると、この検査は「増えていないこと」を
// 言わなくなる（srcscan の P4-22 の上限と同じ理由）。
//
// 2026-11-20 時点の 3 件はいずれも**測定の母数**で、退役端末を含めるのが
// 意図である（外すと過去の数字と比較できない）。
const goneExemptCeiling = 1

// 述語を持つ候補の下限。**この床が要る。**
//
// 走査の形が壊れてクエリが候補から外れると、**この検査は「違反 0 件」で緑に
// なる**（検査していないのに）。「0 件は緑ではない」（CLAUDE.md）。
const goneCoveredFloor = 5

var fromAlerts = regexp.MustCompile(`(?i)FROM\s+alerts\b`)
var countCall = regexp.MustCompile(`(?i)COUNT\s*\(`)

// 「いまの未対応」の印。綴りは揺れている（`'open'` 直書き・語彙パッケージの
// 両方が現役）ので、両方を見る。語彙は下の `goneSQLConsts` で値に展開するので、
// 展開後の `'open','investigating'` にも当たる。
var activeStatus = regexp.MustCompile(`'open'|'investigating'`)

// ★**この検査が見るのは「端末を名指ししない数え方」だけ。**
//
// 端末 1 台に絞った数（端末詳細・ゼロトラストの評点）は、**その端末が退役して
// いても正しい** —— 呼ぶ側が端末を選んでおり、選んだ端末の履歴を見ている。
//
// ★**これは見逃しの宣言であって、問題が無いという判定ではない。** 端末に紐づく
// 数え方は P4-34 に「未調査」として記録し、**2026-11-22 に調べて 5 件直した**
// （P4-35）。そこで分かったのは「端末の一覧を作る側で退役を外せる位置に居る」は
// **「外している」ではない**ということで、9 件のうち 5 件が外していなかった。
// 端末側の守りは `agentstatus.TestNoPerAgentRowListIncludesGone` が持つ。
//
// 綴りを `agent_id` を含むか、では広すぎる（`AND agent_id IS NOT NULL` を足す
// だけで全社の数え方が抜けられる）。**等値で絞るか・`GROUP BY` に入れるか・
// `agents` に継ぐか**の 3 つだけを「端末を名指しした」と見る。どれも
// うっかりでは書けず、書けば結果の形が変わる。
var perAgentEquality = regexp.MustCompile(`agent_id\s*(?:::[a-zA-Z]+)?\s*=`)
var perAgentGroup = regexp.MustCompile(`(?is)GROUP\s+BY[^;]*?agent_id`)
var joinsAgents = regexp.MustCompile(`(?i)\bagents\b`)

func namesAnEndpoint(sql string) bool {
	return perAgentEquality.MatchString(sql) ||
		perAgentGroup.MatchString(sql) ||
		joinsAgents.MatchString(sql)
}

// goneSQLConsts — 値に展開する語彙。
//
// ★**`agentstatus.AlertNotOfGoneAgentSQL` は展開しない。** あれは本文に
// `FROM agents ag` を含むので、展開すると `joinsAgents` に当たり、**直した
// クエリが「端末を名指しした」に落ちて検査の外に出る。** 述語が在ることは
// `UsesIdent`（名前）で見るので、値は要らない。
func goneSQLConsts() map[string]string {
	return map[string]string{
		"alertstatus.ActiveSQL":         alertstatus.ActiveSQL,
		"alertstatus.ClosedSQL":         alertstatus.ClosedSQL,
		"alertstatus.HumanResolvedSQL":  alertstatus.HumanResolvedSQL,
		"alertstatus.IncidentClosedSQL": alertstatus.IncidentClosedSQL,
		"agentstatus.GoneSQL":           agentstatus.GoneSQL,
		"agentstatus.NotGoneSQL":        agentstatus.NotGoneSQL,
		"agentstatus.RetiredSQL":        agentstatus.RetiredSQL,
	}
}

// sqlComment — SQL の中の `--` 注記。**判定の前に落とす。**
//
// Go の注記は AST が初めから渡してこない（そこが正規表現より強い）が、
// **文字列リテラルの中の `-- …` は SQL の本文**として残る。落とさないと
// 「注記に `FROM alerts … 'open'` と書いただけで候補になる」形が戻る。
var sqlComment = regexp.MustCompile(`--[^\n]*`)

func TestAlertOpenCountsExcludeGoneAgents(t *testing.T) {
	root := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("server/ の根が見つからない: %v", err)
	}
	consts := goneSQLConsts()

	var missing, exempt, covered, withheld []string
	var scanned, perAgent int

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
		name := d.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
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
			// **parse の失敗は握りつぶさない。** 読めないことを
			// 「指摘なし」と混ぜない。
			return perr
		}
		raw := strings.Split(string(b), "\n")

		for _, q := range texts {
			sql := sqlComment.ReplaceAllString(q.Text, " ")
			if !fromAlerts.MatchString(sql) || !countCall.MatchString(sql) {
				continue
			}
			if !activeStatus.MatchString(sql) {
				continue // 全履歴・対応済みの集計。退役端末を含めてよい
			}
			where := fmt.Sprintf("%s:%d", rel, q.Line)

			// ★述語は**名前**で見る（値は展開していない。上の注記）。
			if q.UsesIdent("agentstatus.AlertNotOfGoneAgentSQL") {
				covered = append(covered, where)
				continue
			}
			if namesAnEndpoint(sql) {
				perAgent++
				continue // 端末を名指しした数え方。端末側の検査が持つ
			}
			if reason := exemptReasonAbove(raw, q.Line); reason != "" {
				exempt = append(exempt, where+" ← "+reason)
				continue
			}
			// ★**知らない部分がある SQL は「違反」と言わない。**
			// 関数呼び出しや変数は `srcscan.Unknown` で残る。そこに絞り込みが
			// 入っていた可能性を否定できないので、**保留して数える**
			// （黙って緑にも赤にもしない）。
			if q.HasUnknown {
				withheld = append(withheld, where+" ← "+oneLine(sql))
				continue
			}
			missing = append(missing, where+"\n      "+oneLine(sql))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("走査できない: %v", err)
	}
	if scanned == 0 {
		t.Fatal("1 本も走査していない。走査範囲が壊れている（0 件は緑ではない）")
	}

	t.Logf("走査 %d ファイル / 述語あり %d 件・除外 %d 件・不足 %d 件・判定保留 %d 件"+
		"（端末を名指しした数え方 %d 件は端末側の検査が持つ）",
		scanned, len(covered), len(exempt), len(missing), len(withheld), perAgent)
	for _, e := range exempt {
		t.Logf("  除外: %s", e)
	}
	for _, w := range withheld {
		t.Logf("  保留（連結に未知の部分）: %s", w)
	}

	if len(missing) > 0 {
		t.Errorf("`alerts` の「いまの未対応」を数える %d 件に"+
			" `agentstatus.AlertNotOfGoneAgentSQL` がありません。\n"+
			"**退役端末のアラートがその画面だけ数えられ、画面ごとに数が食い違います**"+
			"（実測 2026-11-22: 10,002 件）。\n"+
			"クエリを `FROM alerts al` にして述語を足してください。"+
			"含めるのが意図なら、その場に `// %s <理由>` と書いてください。\n  %s",
			len(missing), goneExemptMarker, strings.Join(missing, "\n  "))
	}
	if len(exempt) > goneExemptCeiling {
		t.Errorf("除外が %d 件に増えています（上限 %d）。"+
			"**上限を上げないこと** —— 上げると、この検査は「増えていないこと」を"+
			"言わなくなります。", len(exempt), goneExemptCeiling)
	}
	// ★**除外にも床が要る。** 上限だけだと、`namesAnEndpoint` が壊れて
	// 全部を「端末を名指しした」に落とすようになっても、除外 0 件・不足 0 件で
	// **緑になる**（変異で確かめた）。検査の範囲が消えたことを、違反が無いことと
	// 混ぜない。
	if len(exempt) < goneExemptCeiling {
		t.Errorf("除外が %d 件に減りました（%d 件のはず）。"+
			"**走査の範囲が壊れている可能性があります** —— 端末を名指しした"+
			"数え方として落としていないか確かめてください。"+
			"本当に減ったのなら上限も下げてください（下げないと、次に増えても"+
			"気づけません）。", len(exempt), goneExemptCeiling)
	}
	if len(covered) < goneCoveredFloor {
		t.Errorf("述語を持つクエリが %d 件しかありません（下限 %d）。"+
			"**走査の形が壊れるとこの検査は「違反 0 件」で緑になります。** "+
			"走査の方を直してください。", len(covered), goneCoveredFloor)
	}
}

// exemptReasonAbove — そのクエリの直上 8 行の注記から理由を拾う。
//
// 理由は 10 文字以上を求める。`// 退役端末を含める理由:` だけ書いて黙らせる
// のを防ぐ（弱い歯止めだが、**何か書かせる**ことが次に読む人への伝達になる）。
func exemptReasonAbove(raw []string, line int) string {
	start := line - 9
	if start < 0 {
		start = 0
	}
	end := line
	if end > len(raw) {
		end = len(raw)
	}
	for i := end - 1; i >= start; i-- {
		l := raw[i]
		idx := strings.Index(l, goneExemptMarker)
		if idx < 0 {
			continue
		}
		reason := strings.TrimSpace(l[idx+len(goneExemptMarker):])
		if len([]rune(reason)) < 10 {
			return ""
		}
		return reason
	}
	return ""
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, srcscan.Unknown, "<未知>")
	s = strings.Join(strings.Fields(s), " ")
	if len([]rune(s)) > 160 {
		s = string([]rune(s)[:160]) + " …"
	}
	return s
}

func mustRel(root, path string) string {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return path
	}
	return rel
}

// ★**判定そのものが効いていることを測る。** 走査ゲートは「出ないこと」を
// 証拠にできないので、**出るべき形を食わせて出ることを確かめる。**
//
// ★とくに「連結の途中の関数呼び出しで切れない」ことは、正規表現版が実際に
// 外した所である（`+uebaNetworkCountSQL(plan)+` の先が見えなかった）。
func TestAlertOpenCountScanSeesPastFunctionCalls(t *testing.T) {
	consts := goneSQLConsts()
	src := []byte("package p\n" +
		"func f() string {\n" +
		"\treturn `SELECT COUNT(*) FROM alerts WHERE ` + g(1) + ` AND status='open'`\n" +
		"}\n" +
		"func g(int) string { return \"\" }\n")
	texts, err := srcscan.SQLStrings("x.go", src, consts)
	if err != nil {
		t.Fatalf("parse できません: %v", err)
	}
	var hit *srcscan.SQLText
	for i := range texts {
		if fromAlerts.MatchString(texts[i].Text) {
			hit = &texts[i]
			break
		}
	}
	if hit == nil {
		t.Fatal("`FROM alerts` の文を 1 つも拾えていません")
	}
	// ★**関数呼び出しの先（`status='open'`）が見えていること。**
	// 正規表現版はここで切れていた。
	if !activeStatus.MatchString(hit.Text) {
		t.Errorf("連結の途中の関数呼び出しで切れています。"+
			"**後半が見えないと「違反 0 件」と「検査した結果 0 件」が区別できません**。\n"+
			"  取れた文: %q", oneLine(hit.Text))
	}
	// ★**知らない部分には印が残っていること。** 空文字で埋めると、そこに
	// 絞り込みがあったかどうかを言えなくなる。
	if !hit.HasUnknown {
		t.Error("関数呼び出しの部分に `srcscan.Unknown` の印が残っていません。" +
			"**空文字で埋めると「絞り込みが無い SQL」に見えます**")
	}
}
