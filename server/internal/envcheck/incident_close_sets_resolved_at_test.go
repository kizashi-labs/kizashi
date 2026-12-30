package envcheck

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/alertstatus"
	"github.com/edr-platform/server/internal/srcscan"
)

// インシデントを閉じる経路は、どれも resolved_at を書くこと。
//
// resolved_at は MTTR（`AVG(resolved_at - created_at)`）の唯一の材料で、
// 集計はどれも `resolved_at IS NOT NULL` で絞る。**閉じたのに resolved_at が
// 空のインシデントは、エラーにならずに MTTR から黙って落ちる。**
//
// 2026-12-11 の見直しで「閉じた 849 件がすべて resolved_at NULL」と報告され、
// 全経路を当たった。検証 EC2 を測り直すと 849 件とも入っていた（報告は
// 測り違い）が、コードには 2 つ穴があった:
//
//	store.IncidentStore.InsertInTenant   POST /incidents は status を受け取り、閉じた
//	                                     状態でも作れるのに resolved_at の列が無かった
//	store.IncidentStore.Update           閉じた側なら毎回 NOW() で上書き（担当の付け
//	                                     替えで解決時刻が動く）・開き直しで残る
//
// ここでは「status を書く文は resolved_at も書く」を、SQL の形で留める。
//
//	UPDATE incidents … SET status = <閉じた側の値か、分からない値>   → SET に resolved_at
//	INSERT INTO incidents (… status …)                              → 列に resolved_at
//
// SET の status が開いた側の文字列（'open' など）なら対象外。
// **プレースホルダは閉じた側として扱う**（どの値が来るかは形からは分からない）。
//
// ★**走査は `srcscan.SQLStrings` で、Go の文字列リテラルだけを見る。** 注記に
// `resolved_at` と書いても満たされない（台帳 P4-22）。scripts/*.sh の SQL
// （p4-31-close-correlation-shells.sh など）は見ていない。
func TestIncidentCloseSetsResolvedAt(t *testing.T) {
	root := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("server/ の根が見つからない: %v", err)
	}
	consts := map[string]string{
		"alertstatus.IncidentClosedSQL": alertstatus.IncidentClosedSQL,
	}

	var bad []string
	seen := map[string]int{} // ファイル → status を書く文の数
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
			return readErr
		}
		scanned++
		texts, perr := srcscan.SQLStrings(path, b, consts)
		if perr != nil {
			return perr
		}
		rel := filepath.ToSlash(mustRel(root, path))
		for _, q := range texts {
			verdict := incidentStatusWriteVerdict(q.Text)
			if verdict == incidentNoStatusWrite {
				continue
			}
			seen[rel]++
			if verdict == incidentStatusWithoutResolvedAt {
				bad = append(bad, rel+":"+strconv.Itoa(q.Line))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// 0 件は緑ではない。走査範囲や判定が壊れても 0 件になる。
	// 知っている書き手が見えていることを確かめる。
	for _, want := range []string{
		"internal/store/incidents.go",                 // InsertInTenant・Update
		"internal/scheduler/stale_incident_closer.go", // 自動クローズ
		"internal/correlation/engine.go",              // 相関インシデントの作成
	} {
		if seen[want] == 0 {
			t.Errorf("%s に incidents の status を書く文が見つからない。走査か判定が壊れている（見えたもの: %v）", want, seen)
		}
	}
	if scanned < 100 {
		t.Fatalf("Go のファイルが %d 本しか見えない。走査範囲が壊れている", scanned)
	}
	t.Logf("Go %d 本を見た。incidents の status を書く文: %v", scanned, seen)

	if len(bad) > 0 {
		t.Errorf("incidents の status を書くのに resolved_at を書いていない文があります。"+
			"閉じたインシデントの resolved_at が空だと、MTTR（resolved_at IS NOT NULL で絞る）から黙って落ちます。\n"+
			"閉じる側なら `resolved_at = COALESCE(resolved_at, NOW())`、作るときは "+
			"`CASE WHEN $N::text IN (`+alertstatus.IncidentClosedSQL+`) THEN NOW() END` を書いてください。\n  %s",
			strings.Join(bad, "\n  "))
	}
}

type incidentStatusVerdict int

const (
	incidentNoStatusWrite incidentStatusVerdict = iota
	incidentStatusWithResolvedAt
	incidentStatusWithoutResolvedAt
)

var (
	incidentUpdate = regexp.MustCompile(`(?is)\bUPDATE\s+incidents\b(?:\s+(?:AS\s+)?[a-z_][a-z0-9_]*)?\s+SET\b(.*?)(?:\bWHERE\b|\bFROM\b|\bRETURNING\b|$)`)
	incidentInsert = regexp.MustCompile(`(?is)\bINSERT\s+INTO\s+incidents\s*\(([^)]*)\)`)
	// SET 句の `status = <値>`。`resolution_status` などの別の列は外す。
	setStatus      = regexp.MustCompile(`(?is)(?:^|[\s,.])status\s*=\s*('[^']*'|[^,]+)`)
	wordStatus     = regexp.MustCompile(`(?i)(?:^|[\s,])status(?:$|[\s,])`)
	wordResolvedAt = regexp.MustCompile(`(?i)\bresolved_at\b`)
)

// incidentStatusWriteVerdict は 1 つの SQL 文を判定する。
func incidentStatusWriteVerdict(sql string) incidentStatusVerdict {
	if m := incidentInsert.FindStringSubmatch(sql); m != nil {
		cols := m[1]
		if !wordStatus.MatchString(cols) {
			return incidentNoStatusWrite
		}
		if wordResolvedAt.MatchString(cols) {
			return incidentStatusWithResolvedAt
		}
		return incidentStatusWithoutResolvedAt
	}
	m := incidentUpdate.FindStringSubmatch(sql)
	if m == nil {
		return incidentNoStatusWrite
	}
	set := m[1]
	sm := setStatus.FindStringSubmatch(set)
	if sm == nil {
		return incidentNoStatusWrite
	}
	if v := strings.TrimSpace(sm[1]); strings.HasPrefix(v, "'") {
		if !alertstatus.IncidentIsClosed(strings.Trim(v, "'")) {
			return incidentNoStatusWrite // 開いた側へ戻すだけの文
		}
	}
	if wordResolvedAt.MatchString(set) {
		return incidentStatusWithResolvedAt
	}
	return incidentStatusWithoutResolvedAt
}

// 判定そのものの検査。走査が 0 件を返しても、判定が壊れていれば意味が無い。
func TestIncidentStatusWriteVerdict(t *testing.T) {
	cases := []struct {
		name string
		sql  string
		want incidentStatusVerdict
	}{
		{"閉じる・resolved_at あり", `UPDATE incidents SET status = 'closed', resolved_at = COALESCE(resolved_at, NOW()) WHERE id = $1`, incidentStatusWithResolvedAt},
		{"閉じる・resolved_at なし", `UPDATE incidents SET status = 'closed', updated_at = NOW() WHERE id = $1`, incidentStatusWithoutResolvedAt},
		{"resolved へ・なし", `UPDATE incidents SET status='resolved' WHERE id=$1`, incidentStatusWithoutResolvedAt},
		{"プレースホルダ・なし", `UPDATE incidents SET status=$2, updated_at=NOW() WHERE id=$1`, incidentStatusWithoutResolvedAt},
		{"プレースホルダ・あり", `UPDATE incidents SET status=$4, resolved_at = CASE WHEN $4 IN ('resolved','closed') THEN NOW() END WHERE id=$1`, incidentStatusWithResolvedAt},
		{"別名つき・なし", `UPDATE incidents i SET status = 'closed' FROM t WHERE i.id = t.id`, incidentStatusWithoutResolvedAt},
		{"開き直し（対象外）", `UPDATE incidents SET status = 'open' WHERE id = $1`, incidentNoStatusWrite},
		{"status を書かない", `UPDATE incidents SET updated_at = NOW() WHERE status = 'closed'`, incidentNoStatusWrite},
		{"WHERE の resolved_at は数えない", `UPDATE incidents SET status = 'closed' WHERE resolved_at IS NULL`, incidentStatusWithoutResolvedAt},
		{"別の列 resolution_status", `UPDATE incidents SET resolution_status = 'x' WHERE id = $1`, incidentNoStatusWrite},
		{"INSERT・なし", `INSERT INTO incidents (title, status) VALUES ($1, $2)`, incidentStatusWithoutResolvedAt},
		{"INSERT・あり", `INSERT INTO incidents (title, status, resolved_at) VALUES ($1, $2, NULL)`, incidentStatusWithResolvedAt},
		{"INSERT・status なし", `INSERT INTO incidents (title) VALUES ($1)`, incidentNoStatusWrite},
		{"別の表", `UPDATE incident_notes SET status = 'closed' WHERE id = $1`, incidentNoStatusWrite},
	}
	for _, c := range cases {
		if got := incidentStatusWriteVerdict(c.sql); got != c.want {
			t.Errorf("%s: got %d, want %d\n  %s", c.name, got, c.want, c.sql)
		}
	}
}
