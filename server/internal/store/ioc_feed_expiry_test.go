package store_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/store"
)

// フィード由来の行は BulkInsert でも期限を持つ（migration 559）。以前は期限を書かず、
// フィードから消えた IOC が永久に有効のまま残った（検証EC2 で約 103 万行）。
func TestBulkInsertGivesFeedRowsARollingExpiry(t *testing.T) {
	db := covTestDB(t)
	s := store.NewIOCStore(db)
	ctx := context.Background()
	pool := db.Pool()

	tag := uuidNewStr()[:8]
	feedVal := "expiry-feed-" + tag + ".test"
	manualVal := "expiry-manual-" + tag + ".test"
	ownedVal := "expiry-owned-" + tag + ".test"
	userID := uuidNewStr()
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, email, password_hash, full_name, role)
		VALUES ($1, $2, 'x', 'expiry', 'analyst')`, userID, "expiry-"+tag+"@example.test"); err != nil {
		t.Fatalf("利用者を作れません: %v", err)
	}
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = pool.Exec(bg, "DELETE FROM ioc_entries WHERE value IN ($1,$2,$3)", feedVal, manualVal, ownedVal)
		_, _ = pool.Exec(bg, "DELETE FROM users WHERE id=$1", userID)
	})

	type state struct {
		active   bool
		expires  *time.Time
		lastSeen *time.Time
	}
	read := func(value string) state {
		t.Helper()
		var st state
		if err := pool.QueryRow(ctx, `SELECT is_active, expires_at, last_seen FROM ioc_entries WHERE type='domain' AND value=$1`,
			value).Scan(&st.active, &st.expires, &st.lastSeen); err != nil {
			t.Fatalf("%s: %v", value, err)
		}
		return st
	}
	insert := func(e *store.IOCEntry) int {
		t.Helper()
		n, err := s.BulkInsert(ctx, []*store.IOCEntry{e})
		if err != nil {
			t.Fatalf("BulkInsert(%s): %v", e.Value, err)
		}
		return n
	}
	near := func(got *time.Time, want time.Duration) bool {
		if got == nil {
			return false
		}
		d := time.Until(*got) - want
		return d > -time.Hour && d < time.Hour
	}

	// 1. フィードから新しく入った行は 30 日の期限と last_seen を持つ。
	if n := insert(&store.IOCEntry{Type: "domain", Value: feedVal, Severity: 7, FeedHost: "feed.example.test"}); n != 1 {
		t.Fatalf("新しい行で inserted=%d, want 1", n)
	}
	if st := read(feedVal); !near(st.expires, 30*24*time.Hour) || st.lastSeen == nil {
		t.Errorf("フィードの行: expires_at=%v last_seen=%v, want 30 日先と今", st.expires, st.lastSeen)
	}

	// 2. 手入力（FeedHost なし）は期限を持たない。
	insert(&store.IOCEntry{Type: "domain", Value: manualVal, Severity: 7})
	if st := read(manualVal); st.expires != nil {
		t.Errorf("手入力の行に期限が付いた: %v", st.expires)
	}

	// 3. 失効して無効になった行がまたフィードに載ったら、有効に戻り期限が延びる。
	//    数は「新しく入れた行」だけなので 0 のまま。
	if _, err := pool.Exec(ctx, `UPDATE ioc_entries SET is_active=FALSE, expires_at=NOW()-INTERVAL '2 days',
		last_seen=NOW()-INTERVAL '40 days' WHERE value=$1`, feedVal); err != nil {
		t.Fatal(err)
	}
	if n := insert(&store.IOCEntry{Type: "domain", Value: feedVal, Severity: 7, FeedHost: "feed.example.test"}); n != 0 {
		t.Errorf("載り直しで inserted=%d, want 0", n)
	}
	if st := read(feedVal); !st.active || !near(st.expires, 30*24*time.Hour) || !near(st.lastSeen, 0) {
		t.Errorf("載り直し: active=%v expires_at=%v last_seen=%v, want 有効・30 日先・今", st.active, st.expires, st.lastSeen)
	}

	// 4. 分析者が止めた（期限内に無効にした）行は、載り直しても有効に戻さない。
	if _, err := pool.Exec(ctx, `UPDATE ioc_entries SET is_active=FALSE WHERE value=$1`, feedVal); err != nil {
		t.Fatal(err)
	}
	insert(&store.IOCEntry{Type: "domain", Value: feedVal, Severity: 7, FeedHost: "feed.example.test"})
	if st := read(feedVal); st.active {
		t.Error("期限内に無効にした行が、フィードの載り直しで有効に戻った")
	}

	// 5. 分析者が入れた行（added_by あり）は、フィードに載っても期限を付けない。
	uid := userID
	insert(&store.IOCEntry{Type: "domain", Value: ownedVal, Severity: 7, AddedBy: &uid})
	insert(&store.IOCEntry{Type: "domain", Value: ownedVal, Severity: 7, FeedHost: "feed.example.test"})
	if st := read(ownedVal); st.expires != nil {
		t.Errorf("分析者の行にフィードが期限を付けた: %v", st.expires)
	}
}

// migration 559 は、フィード由来で期限の無い行にだけ期限を付ける。
// SQL そのものをトランザクションの中で流し、最後に巻き戻す。
func TestMigration559ExpiresOnlyFeedRows(t *testing.T) {
	db := covTestDB(t)
	ctx := context.Background()

	sqlBytes, err := os.ReadFile(filepath.Join("..", "..", "migrations", "559_ioc_feed_rows_expiry.sql"))
	if err != nil {
		t.Fatalf("read migration: %v", err)
	}
	tx, err := db.Pool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	tag := "m559-" + uuidNewStr()[:8]
	userID := uuidNewStr()
	if _, err := tx.Exec(ctx, `INSERT INTO users (id, email, password_hash, full_name, role)
		VALUES ($1, $2, 'x', 'm559', 'analyst')`, userID, tag+"@example.test"); err != nil {
		t.Fatalf("利用者を作れません: %v", err)
	}

	type row struct {
		name, typ, desc string
		hosts           []string
		addedBy         bool
		lastSeenAgo     string // interval。空なら NULL
		updatedAgo      string
		expiresIn       string // 既にある期限。空なら NULL
		want            time.Duration
		wantNull        bool
	}
	rows := []row{
		// 長く載っていない行は、猶予の 1 日で失効する
		{name: "stale-feed", typ: "domain", desc: "Auto-imported from X", hosts: []string{"threatfox.abuse.ch"},
			lastSeenAgo: "60 days", updatedAgo: "60 days", want: 24 * time.Hour},
		// 最近載っていた行は、その時刻から 30 日
		{name: "recent-feed", typ: "domain", desc: "Auto-imported from X", hosts: []string{"cinsscore.com"},
			lastSeenAgo: "5 days", updatedAgo: "20 days", want: 25 * 24 * time.Hour},
		// last_seen が無ければ updated_at から
		{name: "updated-only", typ: "domain", desc: "Auto-imported from X", hosts: []string{"cinsscore.com"},
			updatedAgo: "10 days", want: 20 * 24 * time.Hour},
		// 558 より先に当たっても、古い形の行を取りこぼさない
		{name: "legacy-shape", typ: "url", desc: "malware_distribution",
			updatedAgo: "100 days", want: 24 * time.Hour},
		// 触らない
		{name: "manual", typ: "domain", desc: "analyst", hosts: []string{"cinsscore.com"}, addedBy: true,
			updatedAgo: "60 days", wantNull: true},
		{name: "no-feed", typ: "domain", desc: "enrichment cache", updatedAgo: "60 days", wantNull: true},
		{name: "has-expiry", typ: "domain", desc: "Auto-imported from X", hosts: []string{"cinsscore.com"},
			updatedAgo: "60 days", expiresIn: "3 days", want: 3 * 24 * time.Hour},
	}
	for _, r := range rows {
		var addedBy any
		if r.addedBy {
			addedBy = userID
		}
		hosts := r.hosts
		if hosts == nil {
			hosts = []string{}
		}
		value := r.name + "." + tag + ".test"
		if r.typ == "url" {
			value = "http://" + value + "/x"
		}
		if _, err := tx.Exec(ctx, `INSERT INTO ioc_entries
			(type, value, description, severity, is_active, sources, feed_hosts, added_by, created_at, updated_at, last_seen, expires_at)
			VALUES ($1, $2, $3, 5, TRUE, '{}', $4, $5::uuid,
			        NOW() - INTERVAL '200 days',
			        NOW() - NULLIF($6, '')::interval,
			        NOW() - NULLIF($7, '')::interval,
			        NOW() + NULLIF($8, '')::interval)`,
			r.typ, value, r.desc, hosts, addedBy, r.updatedAgo, r.lastSeenAgo, r.expiresIn); err != nil {
			t.Fatalf("%s: 行を作れません: %v", r.name, err)
		}
	}

	// legacy-shape は 6 月の一括取り込みの 1 行。同じ形の行を同じ時刻に 55 行並べて
	// 「一括で入った」状態にする（558 と同じ条件）。
	if _, err := tx.Exec(ctx, `INSERT INTO ioc_entries (type, value, description, severity, is_active, sources, feed_hosts, created_at, updated_at)
		SELECT 'url', 'http://batch-' || g || '.' || $1 || '.test/x', 'malware_distribution', 5, TRUE, '{}', '{}',
		       NOW() - INTERVAL '200 days', NOW() - INTERVAL '100 days'
		  FROM generate_series(1, 55) g`, tag); err != nil {
		t.Fatalf("一括の行を作れません: %v", err)
	}
	// 同じ形でも一括から離れた 1 行（作成者が消された手入力。added_by は ON DELETE SET NULL）
	loneValue := "http://lone." + tag + ".test/x"
	if _, err := tx.Exec(ctx, `INSERT INTO ioc_entries (type, value, description, severity, is_active, sources, feed_hosts, created_at, updated_at)
		VALUES ('url', $1, 'malware_distribution', 5, TRUE, '{}', '{}', NOW() - INTERVAL '300 days', NOW() - INTERVAL '300 days')`,
		loneValue); err != nil {
		t.Fatalf("離れた行を作れません: %v", err)
	}

	if _, err := tx.Exec(ctx, string(sqlBytes)); err != nil {
		t.Fatalf("migration 559: %v", err)
	}

	var loneExp *string
	if err := tx.QueryRow(ctx, `SELECT expires_at::text FROM ioc_entries WHERE type='url' AND value=$1`, loneValue).Scan(&loneExp); err != nil {
		t.Fatalf("lone: %v", err)
	}
	if loneExp != nil {
		t.Errorf("一括から離れた古い形の 1 行に期限が付いた: %s", *loneExp)
	}

	for _, r := range rows {
		value := r.name + "." + tag + ".test"
		if r.typ == "url" {
			value = "http://" + value + "/x"
		}
		var left *float64 // 期限までの秒数（DB の NOW() 基準）
		if err := tx.QueryRow(ctx, `SELECT EXTRACT(EPOCH FROM expires_at - NOW())::float8 FROM ioc_entries WHERE type=$1 AND value=$2`,
			r.typ, value).Scan(&left); err != nil {
			t.Fatalf("%s: %v", r.name, err)
		}
		if r.wantNull {
			if left != nil {
				t.Errorf("%s: 期限が付いた（残り %.0f 秒）", r.name, *left)
			}
			continue
		}
		if left == nil {
			t.Errorf("%s: 期限が付かない", r.name)
			continue
		}
		if d := time.Duration(*left*float64(time.Second)) - r.want; d < -time.Hour || d > time.Hour {
			t.Errorf("%s: 期限まで %s, want %s", r.name, time.Duration(*left*float64(time.Second)).Round(time.Minute), r.want)
		}
	}
}
