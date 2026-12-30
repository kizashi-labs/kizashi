package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// 見直し B1: トリアージ画面の複数選択（状態）と並べ替えを、一覧が本当に
// 受けること。以前は ORDER BY が決め打ちで、状態は 1 値の完全一致だった。

func TestBuildAlertWhere_StatusesUseAnyWithOneArg(t *testing.T) {
	clause, args := buildAlertWhere(AlertFilter{Statuses: []string{"open", "investigating"}})
	if !strings.Contains(clause, "al.status = ANY($1)") {
		t.Fatalf("複数の状態が ANY で照合されていません: %s", clause)
	}
	if len(args) != 1 {
		t.Fatalf("引数は配列 1 つのはずです: %#v", args)
	}
	got, ok := args[0].([]string)
	if !ok || len(got) != 2 || got[0] != "open" || got[1] != "investigating" {
		t.Fatalf("引数が状態の配列ではありません: %#v", args[0])
	}
}

// 番号が後ろの条件とずれないこと（$1 を状態が取り、端末は $2）。
func TestBuildAlertWhere_StatusesKeepPlaceholderNumbering(t *testing.T) {
	clause, args := buildAlertWhere(AlertFilter{Statuses: []string{"open"}, AgentID: "a"})
	if !strings.Contains(clause, "al.status = ANY($1)") || !strings.Contains(clause, "al.agent_id = $2") {
		t.Fatalf("プレースホルダの番号がずれています: %s", clause)
	}
	if len(args) != 2 {
		t.Fatalf("引数は 2 つのはずです: %#v", args)
	}
}

func TestAlertOrderBy_OnlyFixedClauses(t *testing.T) {
	cases := []struct {
		f    AlertFilter
		want string
	}{
		{AlertFilter{}, "ORDER BY al.created_at DESC, al.id"},
		{AlertFilter{SortBy: "created_at"}, "ORDER BY al.created_at DESC, al.id"},
		{AlertFilter{SortBy: "created_at", SortAsc: true}, "ORDER BY al.created_at ASC, al.id"},
		// 知らない列は SQL に入らない（既定に落ちる）。受け口は 400 にする。
		{AlertFilter{SortBy: "title; DROP TABLE alerts"}, "ORDER BY al.created_at DESC, al.id"},
	}
	for _, c := range cases {
		if got := alertOrderBy(c.f); got != c.want {
			t.Errorf("alertOrderBy(%+v) = %q, want %q", c.f, got, c.want)
		}
	}
}

func TestIsAlertSortColumn(t *testing.T) {
	for _, ok := range []string{"created_at"} {
		if !IsAlertSortColumn(ok) {
			t.Errorf("%q を受けていません", ok)
		}
	}
	// severity は索引（idx_alerts_severity_created）が 596 で落ちているので受けない。
	for _, ng := range []string{"", "severity", "title", "agent_hostname", "assigned_to", "status", "severity DESC"} {
		if IsAlertSortColumn(ng) {
			t.Errorf("%q を受けています（索引が無い／不正な列）", ng)
		}
	}
}

// 実 DB で、並べ替え（作成日時の昇順・降順）と複数の状態が効くこと。
//
// ★DB が無ければ skip する（緑ではない）。手元では TEST_DATABASE_URL を渡して回す。
func TestListAlerts_SortBySeverityAndMultipleStatuses(t *testing.T) {
	pool := goneTestPool(t)
	ctx := context.Background()
	s := &AlertStore{pool: pool}

	marker := fmt.Sprintf("b1-sort-%d", time.Now().UnixNano())
	seed := func(sev int, status string, age time.Duration) {
		t.Helper()
		var id string
		if err := pool.QueryRow(ctx,
			`INSERT INTO alerts (title, description, severity, status, source, created_at)
			 VALUES ($1, 'テスト', $2, $3, 'test', NOW() - $4::interval) RETURNING id::text`,
			fmt.Sprintf("%s sev%d %s", marker, sev, status), sev, status,
			fmt.Sprintf("%d seconds", int(age.Seconds()))).Scan(&id); err != nil {
			t.Fatalf("警報を作れません: %v", err)
		}
		t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM alerts WHERE id = $1::uuid`, id) })
	}
	seed(3, "open", 10*time.Second)          // 最も新しい
	seed(9, "investigating", 20*time.Second) // 最も重い
	seed(6, "resolved", 30*time.Second)
	seed(1, "false_positive", 40*time.Second)

	sevs := func(f AlertFilter) []int {
		t.Helper()
		f.Search, f.Limit = marker, 50
		rows, total, err := s.ListAlerts(ctx, f)
		if err != nil {
			t.Fatalf("ListAlerts: %v", err)
		}
		if total != len(rows) {
			t.Fatalf("件数 %d と一覧 %d 件が食い違います", total, len(rows))
		}
		out := make([]int, 0, len(rows))
		for _, r := range rows {
			out = append(out, r.Severity)
		}
		return out
	}
	eq := func(name string, got, want []int) {
		t.Helper()
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s: 重大度の並び %v, want %v", name, got, want)
		}
	}

	eq("既定（新しい順）", sevs(AlertFilter{}), []int{3, 9, 6, 1})
	eq("古い順", sevs(AlertFilter{SortBy: "created_at", SortAsc: true}), []int{1, 6, 9, 3})
	eq("open と investigating", sevs(AlertFilter{Statuses: []string{"open", "investigating"}}), []int{3, 9})
	eq("状態＋重大度の範囲", sevs(AlertFilter{Statuses: []string{"open", "investigating", "resolved"}, Severity: 5, SeverityMax: 8}), []int{6})
}
