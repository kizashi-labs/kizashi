package store

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// migration 594 と 596 は alerts の索引を 2 本ずつ落とした。根拠は「同じ列で始まる、
// より広い索引が残るので、その列で絞る文は乗り換え先を持つ」ことだけである。
//
// ★**乗り換え先が後から落とされると、この根拠は黙って崩れる。** 555 の注記が
// 書いている通り、索引の棚卸しは統計（走査 0 回）で候補を出すので、走査の
// 少ない乗り換え先が次の棚卸しで「使われていない」と読まれうる。そうなると
// severity や tenant_id だけで絞る文は、索引を失って alerts（検証 EC2 で
// 1.2 GB）を全部読む。**遅くなるだけで何も赤くならない。**
//
// だからここで、乗り換え先が migration で作られ、以後どこでも落とされていない
// ことを留める。注記は srcscan で落として読む（注記の中の DROP INDEX を
// 数えない。594 自身の注記に「戻すとき」の CREATE INDEX がある）。
func TestDroppedAlertsIndexesKeepTheirReplacement(t *testing.T) {
	dir := filepath.Join("..", "..", "migrations")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("migrations を読めない: %v", err)
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	if len(names) < 500 {
		t.Fatalf("migration が %d 本しか見えない。走査範囲が壊れている", len(names))
	}

	code := map[string]string{}
	for _, n := range names {
		c, err := srcscan.ReadCodeOf(filepath.Join(dir, n))
		if err != nil {
			t.Fatalf("%s: %v", n, err)
		}
		code[n] = c
	}

	const (
		m594 = "594_drop_redundant_alerts_indexes.sql"
		m596 = "596_drop_unused_alerts_severity_indexes.sql"
	)
	cases := []struct {
		dropper     string
		dropped     string
		replacement string
		column      string
		create      *regexp.Regexp // 乗り換え先の定義（先頭鍵が落とした索引と同じ列）
	}{
		{m594, "idx_alerts_severity", "idx_alerts_severity_status", "severity",
			regexp.MustCompile(`(?i)CREATE\s+INDEX\s+(IF\s+NOT\s+EXISTS\s+)?idx_alerts_severity_status\s+ON\s+alerts\s*\(\s*severity\s*,`)},
		{m594, "alerts_tenant_idx", "idx_alerts_tenant_created", "tenant_id",
			regexp.MustCompile(`(?i)CREATE\s+INDEX\s+(IF\s+NOT\s+EXISTS\s+)?idx_alerts_tenant_created\s+ON\s+alerts\s*\(\s*tenant_id\s*,`)},
		// 596。並び `severity DESC, created_at DESC` を作る alerts の文は無く、
		// severity で絞る文はこちらへ行く。
		{m596, "idx_alerts_severity_created", "idx_alerts_severity_status", "severity",
			regexp.MustCompile(`(?i)CREATE\s+INDEX\s+(IF\s+NOT\s+EXISTS\s+)?idx_alerts_severity_status\s+ON\s+alerts\s*\(\s*severity\s*,`)},
		// 596。同じ列の部分索引（status <> 'resolved'）。列と向きが同じであることまで留める。
		{m596, "alerts_status_severity_idx", "idx_alerts_status_severity", "status",
			regexp.MustCompile(`(?i)CREATE\s+INDEX\s+(IF\s+NOT\s+EXISTS\s+)?idx_alerts_status_severity\s+ON\s+alerts\s*\(\s*status\s*,\s*severity\s+DESC\s*\)`)},
	}
	for _, c := range cases {
		drops := regexp.MustCompile(`(?i)DROP\s+INDEX\s+(CONCURRENTLY\s+)?(IF\s+EXISTS\s+)?` + regexp.QuoteMeta(c.dropped) + `\s*;`)
		if !drops.MatchString(code[c.dropper]) {
			t.Errorf("%s が %s を落としていない（この検査の前提が変わった）", c.dropper, c.dropped)
		}

		created := ""
		for _, n := range names {
			if c.create.MatchString(code[n]) {
				created = n
				break
			}
		}
		if created == "" {
			t.Errorf("%s の乗り換え先 %s を、先頭鍵が同じ形で作る migration が見つからない", c.dropped, c.replacement)
		}

		dropRepl := regexp.MustCompile(`(?i)DROP\s+INDEX\s+(CONCURRENTLY\s+)?(IF\s+EXISTS\s+)?` + regexp.QuoteMeta(c.replacement) + `\b`)
		for _, n := range names {
			if n > created && dropRepl.MatchString(code[n]) {
				t.Errorf("%s が %s を落としている。これは %s（%s で削除）の乗り換え先で、"+
					"落とすと %s で絞る文が alerts を全部読むようになります。"+
					"落とすなら、先に %s を戻すか、別の乗り換え先を用意すること",
					n, c.replacement, c.dropped, c.dropper[:3], c.column, c.dropped)
			}
		}
	}
}
