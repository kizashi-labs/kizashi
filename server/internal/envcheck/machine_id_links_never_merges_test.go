package envcheck

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// **`agents.machine_id` は世代を繋ぐ印であって、同一性の証明ではない。**
//
// 再インストールで端末は別の ID で登録され直す（設定と証明書が消えて旧 ID を
// 名乗れないため）。同じ 1 台が複数行に割れ、読む側が退役端末を外すので
// （#2040・#2059）古い行のアラートは**どの画面にも出ない**。実測
// (2026-11-23、検証 EC2): 退役 6 行が「誰にも見えない open」を 9,674 件抱えていた。
// 台帳は docs/debt/P4.md の P4-36。
//
// ★**逆向きの危険があるので、直し方を 2 つに分けた。**
//
//	印を付ける（採った）     machine_id を記録し、世代を**並べて見せる**
//	ID を引き継ぐ（退けた）   旧 ID をそのまま使う。クローンした AMI では
//	                         machine id が一致するので、**別の端末のアラートが
//	                         混ざる**。防ぐ条件「古い行が応答を絶っていること」は、
//	                         実測した再登録の形（前の行の最終応答の 18〜35 秒後。
//	                         `online` の定義は「last_seen が 5 分以内」）では
//	                         **直したい場面でちょうど効かない**
//
// この検査は、採らなかった側に後から滑り落ちないように 4 つを留める。
// どれも**壊すと静かに誤る**（画面は普通に動き、別の端末の数字が混ざるだけ）。

var (
	// `agents` 表の machine_id に一意性を付けていないこと。
	uniqueWord = regexp.MustCompile(`(?i)\bUNIQUE\b`)
	// 世代の問い合わせが指紋を**素の等号で**突き合わせていること。
	//
	// ★**`IS NOT NULL` の有無では測れない。** `a.machine_id = me.machine_id` は
	// `NULL = NULL` が false なので、**NULL 同士は等号だけで既に弾かれる**。
	// 片側の `IS NOT NULL` を消しても挙動は 1 つも変わらない（文字列検査に
	// なってしまう）。危ないのは**後から「NULL も繋がるように」直すこと**なので、
	// そこを測る。
	plainEquality = regexp.MustCompile(`(?i)a\.machine_id\s*=\s*me\.machine_id`)
	// NULL 同士を等しくする 2 つの書き方。どちらも入れてはいけない。
	nullsMadeEqual = regexp.MustCompile(`(?i)(COALESCE\s*\([^)]*machine_id|machine_id\s+IS\s+NOT\s+DISTINCT\s+FROM)`)
	// 世代の経路に書き込みが無いこと。
	writeVerb = regexp.MustCompile(`(?i)\b(UPDATE|DELETE\s+FROM|INSERT\s+INTO)\b`)
)

// TestMachineIDLinksGenerationsButNeverMerges は 4 つを測る。
func TestMachineIDLinksGenerationsButNeverMerges(t *testing.T) {
	root := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("server/ の根が見つからない: %v", err)
	}

	// ── 1. `agents` の machine_id に UNIQUE を付けていないこと ──────────
	//
	// ★**付けると、クローンした AMI の 2 台目が登録できなくなる。**
	// migration 111 の `agent_enrollment_requests.machine_id` は UNIQUE だが、
	// あちらは**管理者が 1 件ずつ承認する登録要求**なので別の話である。
	// だから「`machine_id` と `UNIQUE` が同じ文に在る」では数えない ——
	// `agents` 表を触る文に限る。
	migDir := filepath.Join(root, "migrations")
	entries, err := os.ReadDir(migDir)
	if err != nil {
		t.Fatalf("migrations を読めない: %v", err)
	}
	var sawMachineIDMigration int
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		raw, rerr := os.ReadFile(filepath.Join(migDir, e.Name())) // #nosec G304 -- このリポジトリ内
		if rerr != nil {
			continue
		}
		for _, stmt := range strings.Split(stripSQLComments(srcscan.Code(raw)), ";") {
			if !strings.Contains(stmt, "machine_id") {
				continue
			}
			// `agents` 表を触る文か（`agent_enrollment_requests` は別物）。
			if !touchesAgentsTable(stmt) {
				continue
			}
			sawMachineIDMigration++
			if uniqueWord.MatchString(stmt) {
				t.Errorf("%s が `agents.machine_id` に UNIQUE を付けています。\n"+
					"**クローンした AMI では machine id が一致するので、2 台目の登録が失敗します。**\n"+
					"この列は「同じ物理ホストらしい」という印で、同一性の証明ではありません（台帳 P4-36）。\n  %s",
					e.Name(), oneLine(stmt))
			}
		}
	}
	if sawMachineIDMigration == 0 {
		t.Error("`agents.machine_id` を触る migration が 1 件も見つかりません。" +
			"**走査の形が壊れると「違反 0 件」で緑になります**（migration 565 が在るはず）")
	}

	// ── 2 と 3. 世代の問い合わせ ────────────────────────────────────────
	genPath := filepath.Join(root, "internal", "store", "agent_generations.go")
	gen, err := srcscan.ReadCode(genPath)
	if err != nil {
		t.Fatalf("agent_generations.go を読めない: %v", err)
	}
	if !plainEquality.MatchString(gen) {
		t.Error("世代の問い合わせが `a.machine_id = me.machine_id` で突き合わせていません。\n" +
			"★**素の等号であることが守りです** —— `NULL = NULL` は false なので、" +
			"指紋の無い端末どうしはこれだけで弾かれます（走査の形が変わったのなら、" +
			"この検査も直してください）。")
	}
	if m := nullsMadeEqual.FindString(gen); m != "" {
		t.Errorf("世代の問い合わせが NULL 同士を等しくしています（%q）。\n"+
			"**指紋の無い端末どうしが「同じ物理ホスト」として並びます** —— 指紋を送らない"+
			"旧版の端末が大半なので、ほぼ全台が互いの世代として出ます。\n"+
			"`COALESCE` も `IS NOT DISTINCT FROM` も使わず、素の等号にしてください。", m)
	}
	if writeVerb.MatchString(gen) {
		t.Error("世代の経路に書き込みがあります。\n" +
			"★**行は統合しません。** `alerts.agent_id` の付け替えは不可逆で、" +
			"根拠は hostname の一致と時刻の近さだけです（自動命名では別の端末が" +
			"同じ名前を持ち得る）。台帳 P4-36 の案3 を退けた理由です。")
	}

	// ── 4. 登録が machine_id から ID を決めていないこと ──────────────────
	//
	// ★**ここが滑ると、クローンの誤りがそのまま入る。** `enrollAgentID` は
	// 「どの ID に証明書を出すか」を決める関数で、ここに指紋が入ると
	// 「同じ指紋なら同じ端末」という判断になる。
	hPath := filepath.Join(root, "internal", "ingestion", "handler.go")
	h, err := srcscan.ReadCode(hPath)
	if err != nil {
		t.Fatalf("handler.go を読めない: %v", err)
	}
	body := funcBody(h, "func (s *Server) enrollAgentID(")
	if body == "" {
		t.Fatal("`enrollAgentID` が見つかりません。" +
			"名前が変わったのなら、この検査も直してください（**見つからないまま緑にしない**）")
	}
	if strings.Contains(body, "MachineId") || strings.Contains(body, "MachineID") {
		t.Errorf("`enrollAgentID` が端末の指紋を見ています。\n"+
			"★**指紋で ID を決めないこと。** クローンした AMI では一致するので、"+
			"別の端末に前の端末の ID と履歴が渡ります。\n"+
			"防ぐ条件「古い行が応答を絶っていること」は、実測した再登録の形"+
			"（最終応答の 18〜35 秒後）では効きません（台帳 P4-36）。\n  %s",
			oneLine(body))
	}
}

// touchesAgentsTable — その文が `agents` 表を触っているか。
//
// ★`agent_enrollment_requests` に当てないこと。`agents` の直後が単語の続きで
// ないことまで見る（`agents_`・`agents x` のような別名は無いので単語境界で足りる）。
var agentsTable = regexp.MustCompile(`(?i)\b(TABLE|ON|INTO|UPDATE)\s+(ONLY\s+)?agents\b`)

func touchesAgentsTable(stmt string) bool { return agentsTable.MatchString(stmt) }

// stripSQLComments は `--` 以降を落とす。**注記に書いた語で判定しないため。**
var sqlLineComment = regexp.MustCompile(`--[^\n]*`)

func stripSQLComments(s string) string { return sqlLineComment.ReplaceAllString(s, " ") }

// funcBody は見出しの行から、次の行頭 `}` までを返す（粗く切る）。
func funcBody(code, header string) string {
	i := strings.Index(code, header)
	if i < 0 {
		return ""
	}
	rest := code[i:]
	if j := strings.Index(rest, "\n}\n"); j > 0 {
		return rest[:j]
	}
	return rest
}
