package store

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/agentstatus"

	"github.com/edr-platform/server/internal/srcscan"
)

// この 1 本が守るのは、**この repo で 5 度目の CHECK 追記漏れ**である。
//
// `internal/license.Manager.GetUsage` は最初から
//
//	SELECT COUNT(*) FROM agents WHERE status != 'deleted'
//
// で使用台数を数えていた。ところが agents_status_check は
// ('online','offline','isolated','error','inactive') しか許さないので、
// **'deleted' の行は存在し得ず、この除外は一度も効いたことがなかった。**
// 結果、端末を台帳から外す手段が hard DELETE しか無く、agents を参照する
// 外部キー 23 本の大半が ON DELETE CASCADE なので、一覧の削除ボタン 1 回で
// その端末のアラート履歴まで消える状態だった（実測: 二重登録された Windows
// 機の古い方に 68,190 件のアラートが紐付いていた）。
//
// 先行例は events.event_type の 3 回と rules.curate_state の 1 回
// (`internal/detection/curate_state_constraint_test.go`)。
//
// agents.status に新しい値を足すときは、**migration も同じ PR に入れること。**

var (
	agentsStatusSQLComment = regexp.MustCompile(`--[^\n]*`)
	agentsStatusLiteral    = regexp.MustCompile(`'([a-z0-9_]+)'`)
	// agents の status を読み書きする箇所に直書きされたリテラル。
	// 綴りではなく**式の形**で拾うので、別の関数に増えても追随する。
	agentsStatusUseRe = regexp.MustCompile(`status\s*(?:!=|=)\s*'([a-z0-9_]+)'`)
	// 直前に現れた対象テーブル。agents.go は alerts も更新する
	// （`UPDATE alerts SET status = 'resolved'`）ので、テーブルを見ないと
	// 別の表の語彙を agents の欠落として報告してしまう。
	sqlTableRe = regexp.MustCompile(`(?i)\b(?:UPDATE|INTO|FROM|JOIN)\s+([a-z_][a-z0-9_]*)`)
)

// agentStatusLiteralsFor は、直前に現れたテーブル名が agents である
// status リテラルだけを返す。
//
// 走査を「ファイル単位」ではなく「文単位」にしているのは、同じファイルが
// 複数の表を触るため。**これが無いと alerts の 'open'/'resolved' を
// agents の CHECK 漏れとして報告する。**
func agentStatusLiteralsFor(src string) []string {
	type mark struct {
		pos   int
		table string
	}
	var marks []mark
	for _, m := range sqlTableRe.FindAllStringSubmatchIndex(src, -1) {
		marks = append(marks, mark{pos: m[0], table: strings.ToLower(src[m[2]:m[3]])})
	}
	tableAt := func(pos int) string {
		table := ""
		for _, mk := range marks {
			if mk.pos > pos {
				break
			}
			table = mk.table
		}
		return table
	}

	var out []string
	for _, m := range agentsStatusUseRe.FindAllStringSubmatchIndex(src, -1) {
		if tableAt(m[0]) != "agents" {
			continue
		}
		out = append(out, src[m[2]:m[3]])
	}
	return out
}

// permittedAgentStatuses は migrations 一式から
// 「agents.status に許可されうる値」の上界を復元する。
//
// agents_status_check に触れる migration に現れる引用符付きリテラルを
// 全部集めるという粗い上界を取る（SQL パーサを書かないため）。過大評価は
// 偽陰性の方向にしか効かず、実際の欠陥（値がどの migration にも一度も
// 現れない）はこの粗さでも確実に捕まる。
func permittedAgentStatuses(t *testing.T) (map[string]bool, int) {
	t.Helper()
	dir := filepath.Join("..", "..", "migrations")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("migrations を読めません: %v", err)
	}
	permitted := map[string]bool{}
	touched := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatalf("%s: %v", e.Name(), err)
		}
		body := agentsStatusSQLComment.ReplaceAllString(srcscan.Code(b), "")
		if !strings.Contains(body, "agents_status_check") {
			continue
		}
		touched++
		for _, m := range agentsStatusLiteral.FindAllStringSubmatch(body, -1) {
			permitted[m[1]] = true
		}
	}
	if touched == 0 {
		t.Fatal("agents_status_check に触れる migration が 1 本も見つかりません。" +
			"制約名が変わったなら、この検査の目印も直すこと")
	}
	return permitted, touched
}

// 実装が agents.status に書く/で絞る値が、すべて CHECK 制約の語彙に
// 載っていること。
func TestAgentStatusValuesArePermittedByMigrations(t *testing.T) {
	permitted, touched := permittedAgentStatuses(t)

	// agents.status だけを扱う 2 ファイル。ほかのテーブルの status 列を
	// 巻き込まないよう、走査先は絞ってある。
	sources := []string{
		filepath.Join("agents.go"),
	}
	used := map[string][]string{}
	for _, src := range sources {
		b, err := os.ReadFile(src)
		if err != nil {
			t.Fatalf("%s: %v。ファイルが移動したならこの検査の走査先も直すこと", src, err)
		}
		for _, status := range agentStatusLiteralsFor(srcscan.Code(b)) {
			used[status] = append(used[status], src)
		}
	}
	if len(used) == 0 {
		t.Fatal("agents.status を扱う式が 1 つも見つかりません。" +
			"式の形が変わったなら、この検査の目印も直すこと")
	}

	for status, srcs := range used {
		if !permitted[status] {
			t.Errorf("status=%q を %v が使っていますが、agents_status_check に"+
				"入っていません（%d 本の migration を見ました）。"+
				"DB は 23514 で拒否しますが、呼び出し側は静かに失敗します",
				status, srcs, touched)
		}
	}
}

// 退役の語彙が、ライセンス計上の除外と一致していること。
//
// **この 2 つがずれると、退役させた端末がプランの台数を食い続けます。**
// 外形は「一覧に出ないのに上限に達する」で、原因に辿り着きにくい。
func TestRetiredStatusMatchesLicenseExclusion(t *testing.T) {
	permitted, _ := permittedAgentStatuses(t)
	if !permitted["deleted"] {
		t.Fatal("agents_status_check に 'deleted' がありません。" +
			"license.GetUsage の `status != 'deleted'` が効きません")
	}

	b, err := os.ReadFile("agents.go")
	if err != nil {
		t.Fatal(err)
	}
	// 退役印は綴りでも `agentstatus.Deleted` 経由でもよい。値で比べるため、
	// 定数の連結を畳んでから見る（綴りを固定すると、共有語彙に寄せた側が
	// 違反に見える）。
	if agentstatus.Deleted != "deleted" {
		t.Fatalf("agentstatus.Deleted が %q です。ライセンス計上の除外は 'deleted' を見ています",
			agentstatus.Deleted)
	}
	src := strings.ReplaceAll(srcscan.Code(b), "'`+agentstatus.Deleted+`'", "'deleted'")
	if !strings.Contains(src, "SET status = 'deleted'") {
		t.Error("RetireAgent が 'deleted' を書いていません。" +
			"ライセンス計上の除外と同じ綴りである必要があります")
	}
	if !strings.Contains(src, "status != 'deleted'") {
		t.Error("一覧が退役端末を除外していません")
	}
}
