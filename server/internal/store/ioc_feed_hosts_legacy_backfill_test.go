package store_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// migration 558 は、説明文の形から配布元が 1 つに決まり、しかも一括で入った古い行だけを埋める。
// migration の SQL そのものを、すべての migration が当たった DB の上で
// トランザクションの中で流し、最後に巻き戻す（他の試験の行には触らない）。
//
// 「埋めない」側の行を同じ DB に並べるのがこの試験の要点。埋める側だけだと、
// 条件を外して全行に配布元を書く変異でも通ってしまう。
func TestMigration558FillsOnlyRowsWhoseFeedIsUnambiguous(t *testing.T) {
	db := covTestDB(t)
	ctx := context.Background()

	sqlBytes, err := os.ReadFile(filepath.Join("..", "..", "migrations", "558_ioc_feed_hosts_legacy_backfill.sql"))
	if err != nil {
		t.Fatalf("read migration: %v", err)
	}

	tx, err := db.Pool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	tag := "m558-" + uuidNewStr()[:8]
	userID := uuidNewStr()
	if _, err := tx.Exec(ctx, `INSERT INTO users (id, email, password_hash, full_name, role)
		VALUES ($1, $2, 'x', 'm558', 'analyst')`, userID, tag+"@example.test"); err != nil {
		t.Fatalf("利用者を作れません: %v", err)
	}

	// 当時の一括取り込みを模す時刻。他の行と前後 5 分が重ならないよう、遠い過去に置く。
	const batchAt = "2001-02-03 04:05:00+00"
	const loneAt = "2001-02-05 04:05:00+00" // 一括から 2 日離れた 1 行

	type row struct {
		name, typ, value, desc, createdAt string
		sec                               int // createdAt からずらす秒数
		sources, hosts                    []string
		addedBy                           bool
		want                              string // 期待する feed_hosts（カンマ区切り）
	}
	var rows []row
	// 一括で入った行（埋める）。URLhaus は 60 行を 70 秒にまたがって置き、分の境目も跨がせる。
	for i := 0; i < 60; i++ {
		rows = append(rows, row{
			name: fmt.Sprintf("urlhaus-%d", i), typ: "url",
			value:     fmt.Sprintf("http://%s.test/%d.exe", tag, i),
			desc:      "malware_distribution",
			createdAt: batchAt, sec: 30 + i,
			want: "urlhaus.abuse.ch",
		})
	}
	for i := 0; i < 60; i++ {
		desc := "malicious"
		if i%2 == 1 {
			desc = "Bergen#40.7938995361,-74.0258026123#3"
		}
		rows = append(rows, row{
			name: fmt.Sprintf("otx-%d", i), typ: "ip",
			value: fmt.Sprintf("198.51.100.%d/%s", i, tag), desc: desc,
			createdAt: batchAt, want: "reputation.alienvault.com",
		})
	}
	// 埋めない
	rows = append(rows,
		// 作った分析者が消されて added_by が NULL になった手入力（ON DELETE SET NULL）
		row{name: "deleted-creator-ip", typ: "ip", value: "203.0.113.1/" + tag, desc: "malicious", createdAt: loneAt, want: ""},
		row{name: "deleted-creator-url", typ: "url", value: "http://" + tag + ".test/lone.exe", desc: "malware_distribution", createdAt: loneAt, want: ""},
		// 一括の中にあっても、次のどれかに当たれば埋めない
		row{name: "manual-malicious", typ: "ip", value: "203.0.113.2/" + tag, desc: "malicious", createdAt: batchAt, addedBy: true, want: ""},
		row{name: "has-sources", typ: "url", value: "http://" + tag + ".test/src.exe", desc: "malware_distribution", createdAt: batchAt, sources: []string{"urlhaus"}, want: ""},
		row{name: "text-list", typ: "ip", value: "203.0.113.3/" + tag, desc: "feed-auto-import", createdAt: batchAt, sources: []string{"custom"}, want: ""},
		row{name: "one-word-city", typ: "ip", value: "203.0.113.4/" + tag, desc: "Mateus", createdAt: batchAt, want: ""},
		row{name: "ip-not-url", typ: "ip", value: "203.0.113.5/" + tag, desc: "malware_distribution", createdAt: batchAt, want: ""},
		row{name: "already-known", typ: "ip", value: "203.0.113.6/" + tag, desc: "malicious", createdAt: batchAt, hosts: []string{"cinsscore.com"}, want: "cinsscore.com"},
	)

	for _, r := range rows {
		var addedBy any
		if r.addedBy {
			addedBy = userID
		}
		sources := r.sources
		if sources == nil {
			sources = []string{}
		}
		hosts := r.hosts
		if hosts == nil {
			hosts = []string{}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO ioc_entries (type, value, description, severity, is_active, sources, feed_hosts, added_by, created_at)
			VALUES ($1, $2, $3, 5, TRUE, $4, $5, $6::uuid, $7::timestamptz + make_interval(secs => $8))`,
			r.typ, r.value, r.desc, sources, hosts, addedBy, r.createdAt, r.sec); err != nil {
			t.Fatalf("%s: 行を作れません: %v", r.name, err)
		}
	}

	if _, err := tx.Exec(ctx, string(sqlBytes)); err != nil {
		t.Fatalf("migration 558: %v", err)
	}

	for _, r := range rows {
		var got []string
		if err := tx.QueryRow(ctx, `SELECT feed_hosts FROM ioc_entries WHERE type=$1 AND value=$2`, r.typ, r.value).Scan(&got); err != nil {
			t.Fatalf("%s: %v", r.name, err)
		}
		if g := strings.Join(got, ","); g != r.want {
			t.Errorf("%s: feed_hosts = %q, want %q", r.name, g, r.want)
		}
	}
}
