package store_test

import (
	"context"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/store"
)

// FeedHost は配布元の名前。ホスト名を小文字で返し、読めなければ空（推測で埋めない）。
func TestFeedHost(t *testing.T) {
	cases := map[string]string{
		"https://ThreatFox.abuse.ch/export/csv/recent/": "threatfox.abuse.ch",
		"http://user:pw@cinsscore.com:8080/list.txt":    "cinsscore.com",
		"  https://lists.blocklist.de/lists/all.txt ":   "lists.blocklist.de",
		"not a url": "",
		"":          "",
		"://broken": "",
	}
	for in, want := range cases {
		if got := store.FeedHost(in); got != want {
			t.Errorf("FeedHost(%q) = %q, want %q", in, got, want)
		}
	}
}

// api の取り込み（BulkInsert）も配布元を残す（migration 556）。以前は
// source_feed も sources も書かず、検証EC2 で約 103 万行の出どころが空だった。
func TestBulkInsertRecordsFeedHosts(t *testing.T) {
	db := covTestDB(t)
	s := store.NewIOCStore(db)
	ctx := context.Background()

	value := "feedhost-" + uuidNewStr()[:6] + ".test"
	t.Cleanup(func() {
		_, _ = db.Pool().Exec(context.Background(), "DELETE FROM ioc_entries WHERE value=$1", value)
	})
	hosts := func() string {
		t.Helper()
		var h []string
		if err := db.Pool().QueryRow(ctx, "SELECT feed_hosts FROM ioc_entries WHERE value=$1", value).Scan(&h); err != nil {
			t.Fatalf("feed_hosts: %v", err)
		}
		return strings.Join(h, ",")
	}
	insert := func(host string) int {
		t.Helper()
		n, err := s.BulkInsert(ctx, []*store.IOCEntry{{Type: "domain", Value: value, Severity: 7, FeedHost: host}})
		if err != nil {
			t.Fatalf("BulkInsert(%q): %v", host, err)
		}
		return n
	}

	if n := insert("a.example.test"); n != 1 {
		t.Errorf("新しい行で inserted=%d, want 1", n)
	}
	if got := hosts(); got != "a.example.test" {
		t.Errorf("feed_hosts = %q", got)
	}
	// 同じ配布元の再取り込みは何も変えない。
	if n := insert("a.example.test"); n != 0 {
		t.Errorf("再取り込みで inserted=%d, want 0", n)
	}
	// 別の配布元に載ったら足す。足しても「新しく入れた行」には数えない。
	if n := insert("b.example.test"); n != 0 {
		t.Errorf("配布元の追加で inserted=%d, want 0", n)
	}
	// 配布元の無い取り込み（手入力のファイルなど）は何も足さない。
	insert("")
	if got := hosts(); got != "a.example.test,b.example.test" {
		t.Errorf("feed_hosts = %q, want a.example.test,b.example.test", got)
	}
}
