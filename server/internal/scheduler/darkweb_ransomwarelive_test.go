package scheduler

// ransomware.live の被害者リストの同期。
//
// 少なくとも 6 時間ごとに同じリストを読み直すので、重複確認が効かないと、
// 同じ 1 件の被害について検知行・重大アラート・緊急通知が増え続ける。

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// ransomwareLiveFixture は監視ドメインを 1 件登録し、victims を返すサーバと、
// 緊急通知を数える受け口へ向けたスケジューラを返す。
func ransomwareLiveFixture(t *testing.T, pool *pgxpool.Pool, domain string, victims []map[string]any) (*DarkWebScheduler, *atomic.Int32) {
	t.Helper()
	ctx := context.Background()

	cleanup := func() {
		_, _ = pool.Exec(ctx, `DELETE FROM darkweb_findings WHERE monitor_value = $1`, domain)
		_, _ = pool.Exec(ctx, `DELETE FROM darkweb_monitors WHERE value = $1`, domain)
		_, _ = pool.Exec(ctx, `DELETE FROM alerts WHERE source = 'darkweb' AND description LIKE '%' || $1 || '%'`, domain)
	}
	cleanup()
	t.Cleanup(cleanup)

	if _, err := pool.Exec(ctx, `
		INSERT INTO darkweb_monitors (monitor_type, value, enabled)
		VALUES ('domain', $1, TRUE)`, domain); err != nil {
		t.Fatalf("seed darkweb_monitors: %v", err)
	}

	body, err := json.Marshal(victims)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}))
	t.Cleanup(feed.Close)

	var notified atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		notified.Add(1)
	}))
	t.Cleanup(hook.Close)

	s := NewDarkWebScheduler(pool, "", false).WithAlertNotify("", hook.URL, nil)
	s.ransomwareLiveURL = feed.URL
	return s, &notified
}

func countDarkwebAlerts(t *testing.T, pool *pgxpool.Pool, domain string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), `
		SELECT COUNT(*) FROM alerts
		WHERE source = 'darkweb' AND description LIKE '%' || $1 || '%'`, domain).Scan(&n); err != nil {
		t.Fatalf("アラート件数の確認: %v", err)
	}
	return n
}

// TestSyncRansomwareLive_IsIdempotent は、同じ被害を何度読んでも 1 回しか
// 知らせないこと。同じグループの別の被害者は、別の件として残ること。
func TestSyncRansomwareLive_IsIdempotent(t *testing.T) {
	pool := darkwebTestPool(t)
	const domain = "itest-rl-dedup.example"
	now := time.Now().UTC().Format(time.RFC3339Nano)

	s, notified := ransomwareLiveFixture(t, pool, domain, []map[string]any{
		{"group_name": "LockBit", "post_title": "Itest Corp", "website": "www." + domain, "country": "JP", "discovered": now},
		{"group_name": "LockBit", "post_title": "Itest Subsidiary", "website": "sub." + domain, "country": "", "discovered": now},
		{"group_name": "LockBit", "post_title": "Unrelated", "website": "other.example", "country": "US", "discovered": now},
	})

	for range 3 {
		s.syncRansomwareLive(context.Background())
	}

	if got := countFindings(t, pool, domain); got != 2 {
		t.Errorf("3 回同期した後の検知行 = %d, want 2", got)
	}
	if got := countDarkwebAlerts(t, pool, domain); got != 2 {
		t.Errorf("3 回同期した後のアラート = %d, want 2", got)
	}
	if got := notified.Load(); got != 2 {
		t.Errorf("3 回同期した後の緊急通知 = %d, want 2", got)
	}
}

// TestSyncRansomwareLive_LongMultibyteDescription は、長い日本語の概要でも
// 検知行を保存できること。文字の途中で切ると PostgreSQL が不正な UTF-8 として
// 断り、行が残らないので、緊急通知だけが毎回出る。
func TestSyncRansomwareLive_LongMultibyteDescription(t *testing.T) {
	pool := darkwebTestPool(t)
	const domain = "itest-rl-utf8.example"

	s, notified := ransomwareLiveFixture(t, pool, domain, []map[string]any{{
		"group_name": "Akira", "post_title": "試験株式会社", "website": domain, "country": "JP",
		"discovered":  time.Now().UTC().Format(time.RFC3339Nano),
		"description": strings.Repeat("あ", 300), // 1 文字 3 バイト。200 は 3 の倍数でない
	}})

	for range 2 {
		s.syncRansomwareLive(context.Background())
	}

	if got := countFindings(t, pool, domain); got != 1 {
		t.Errorf("検知行 = %d, want 1", got)
	}
	if got := countDarkwebAlerts(t, pool, domain); got != 1 {
		t.Errorf("アラート = %d, want 1", got)
	}
	if got := notified.Load(); got != 1 {
		t.Errorf("緊急通知 = %d, want 1", got)
	}
}

func TestTruncateRunes(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"abc", "abc"},
		{"abcd", "abc..."},
		{"あいう", "あいう"},
		{"あいうえ", "あいう..."},
	} {
		if got := truncateRunes(tc.in, 3); got != tc.want {
			t.Errorf("truncateRunes(%q, 3) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
