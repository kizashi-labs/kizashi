package envcheck

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// **`agents` に列を足したら、ingestion の列単位 GRANT も足すこと。**
//
// migration 560 は `edr_ingest` に `agents` への INSERT / UPDATE を**列を名指しで**
// 与えている（更新トークンの列を書かせないため）。列を足しただけでは ingestion は
// その列に書けず、**登録そのものが失敗する**。
//
//	ERROR: permission denied for table agents (SQLSTATE 42501)
//
// ★**「表」と出るので、列の付け足しが原因だと読み取りにくい。** 列単位の権限が
// 足りないときも PostgreSQL は `for table` と言う。
//
// ★**DB の無い手元では気づけない。** これを捕まえるのは `cmd/ingestion` の
// `TestEnrollAndRenewThroughTheSigner`（DB が要る）で、DB が無ければ skip される。
// 実測 (2026-11-24): migration 565 で GRANT を忘れ、**手元の検査は全部緑のまま
// CI で初めて落ちた**。この検査は、その往復を手元で終わらせるために在る。
//
// ★**書かせたくない列もある**（`cert_renewal_*` のように、ingestion に置かせない
// ことが設計）。そういう列は GRANT せず、同じ migration に理由を書く。
const noIngestGrantMarker = "ingestion は書かない理由:"

// 560 より後の migration だけを見る。560 以前の列は 560 自身が数え上げている。
const ingestRoleMigration = 560

var (
	addsAgentsColumn = regexp.MustCompile(
		`(?i)ALTER\s+TABLE\s+(?:public\.)?agents\s+ADD\s+COLUMN\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-z_][a-z0-9_]*)`)
	// ★**INSERT と UPDATE を合算しないこと。** 合算すると、片方だけ GRANT して
	// も緑になる（変異で分かった）。実際の `UpsertAgent` は
	// `INSERT … ON CONFLICT DO UPDATE` なので**両方要る** —— INSERT の権限が
	// 無ければ新規登録が、UPDATE の権限が無ければ 2 回目の登録が落ちる。
	grantsInsertToIngest = regexp.MustCompile(
		`(?is)GRANT\s+INSERT\s*\(([^)]*)\)\s*ON\s+(?:public\.)?agents\s+TO\s+edr_ingest`)
	grantsUpdateToIngest = regexp.MustCompile(
		`(?is)GRANT\s+UPDATE\s*\(([^)]*)\)\s*ON\s+(?:public\.)?agents\s+TO\s+edr_ingest`)
	migNumber = regexp.MustCompile(`^(\d+)_`)
)

func TestNewAgentsColumnsAreGrantedToTheIngestRole(t *testing.T) {
	dir := filepath.Join("..", "..", "migrations")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("migrations を読めない: %v", err)
	}

	var checked int
	var bad []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		m := migNumber.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		n, convErr := strconv.Atoi(m[1])
		if convErr != nil || n <= ingestRoleMigration {
			continue
		}
		raw, rerr := os.ReadFile(filepath.Join(dir, e.Name())) // #nosec G304 -- このリポジトリ内
		if rerr != nil {
			continue
		}
		// ★**注記は落としてから列を探す。** 「将来 xxx 列を足す」と書いた注記で
		// この検査が鳴る／満たされるのを避ける。
		body := stripSQLComments(string(raw))

		cols := map[string]bool{}
		for _, hit := range addsAgentsColumn.FindAllStringSubmatch(body, -1) {
			cols[strings.ToLower(hit[1])] = true
		}
		if len(cols) == 0 {
			continue
		}
		checked++

		grantedFor := func(re *regexp.Regexp) map[string]bool {
			out := map[string]bool{}
			for _, g := range re.FindAllStringSubmatch(body, -1) {
				for _, c := range strings.Split(g[1], ",") {
					out[strings.ToLower(strings.TrimSpace(c))] = true
				}
			}
			return out
		}
		grantedInsert := grantedFor(grantsInsertToIngest)
		grantedUpdate := grantedFor(grantsUpdateToIngest)
		// 理由は**注記に書く**ので、落とす前の中身で探す。
		exempt := strings.Contains(string(raw), noIngestGrantMarker)

		for c := range cols {
			if exempt {
				continue
			}
			var missing []string
			if !grantedInsert[c] {
				missing = append(missing, "INSERT")
			}
			if !grantedUpdate[c] {
				missing = append(missing, "UPDATE")
			}
			if len(missing) > 0 {
				bad = append(bad, fmt.Sprintf("%s の %s（%s）",
					e.Name(), c, strings.Join(missing, " と ")))
			}
		}
	}

	t.Logf("560 より後に agents へ列を足す migration: %d 件 / 違反 %d 件", checked, len(bad))
	if checked == 0 {
		t.Error("`ALTER TABLE agents ADD COLUMN` を含む migration（560 より後）が " +
			"1 件も見つかりません。**走査の形が壊れると「違反 0 件」で緑になります**" +
			"（565 が在るはず）")
	}
	if len(bad) > 0 {
		t.Errorf("次の列が `edr_ingest` に GRANT されていません: %s\n"+
			"**ingestion がその列に書けないので、端末の登録が丸ごと失敗します**"+
			"（`permission denied for table agents` (42501)。★列単位の権限でも"+
			"「表」と出るので読み取りにくい）。\n"+
			"  `GRANT INSERT (<列>) ON agents TO edr_ingest;` と UPDATE を足してください。\n"+
			"  ingestion に**書かせない**列なら、同じ migration に `%s <理由>` と書いてください。",
			strings.Join(bad, " / "), noIngestGrantMarker)
	}
}
