package store

import (
	"context"
	"strings"
	"testing"
)

// IOC の一覧の並びが idx_ioc_entries_created に乗ること。
//
// 検証 EC2 の ioc_entries は約 100 万行あり、索引の並びから外れると 1 ページごとに
// 表を全部読んで並べ直す。速さは試験の小さい表では測れないので、並べ直し（Sort）が
// 計画に出ないことを見る。enable_seqscan を切るのは、小さい表では全部読むほうが
// 安く、索引が使えるのに選ばれないため。
func TestIOCListOrderUsesTheCreatedIndex(t *testing.T) {
	pool := covTestDBLocal(t)
	ctx := WithSystemAccess(context.Background())

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SET LOCAL enable_seqscan = off`); err != nil {
		t.Fatal(err)
	}

	rows, err := tx.Query(ctx, `EXPLAIN SELECT i.id FROM ioc_entries i`+iocListOrder+` LIMIT 50`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan strings.Builder
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(line + "\n")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if got := plan.String(); !strings.Contains(got, "idx_ioc_entries_created") || strings.Contains(got, "Sort") {
		t.Errorf("一覧の並び（%s）が索引に乗りません:\n%s", iocListOrder, got)
	}
}
