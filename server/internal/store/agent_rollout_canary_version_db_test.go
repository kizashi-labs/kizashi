package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/store"
)

// カナリアが新しい版を実際に動かしているかを実スキーマで数えること
// （自動昇格の材料。2026-12-11 の見直し）。
//
// 健全性アラート 0 件は、次の 3 つでも 0 件になる。以前の自動昇格はこれらを
// 「健全」と読んで全台へ広げていた。どれも数えないことを確かめる:
//
//	stuck   更新に 3 回失敗して中止 → 前の版のまま、届いてはいる
//	pinned  1.4.99 で手で固定      → 降格ガードが提示を拒む、届いてはいる
//	offline その版だが最終受信が古い → いま浸しているとは言えない
func TestAgentRolloutStore_CountsCanaryHostsOnVersion(t *testing.T) {
	db := covTestDB(t)
	s := store.NewAgentRolloutStore(db.Pool())
	ctx := context.Background()

	type seed struct {
		id, host, ver string
		seenAgo       time.Duration
	}
	seeds := []seed{
		{uuidNewStr(), "cv-stuck", "1.4.57", time.Minute},
		{uuidNewStr(), "cv-pinned", "1.4.99-hold", time.Minute},
		{uuidNewStr(), "cv-offline", "1.4.58", 2 * time.Hour},
		{uuidNewStr(), "cv-good", "v1.4.58", time.Minute}, // 先頭の v は無視する
		{uuidNewStr(), "cv-notcanary", "1.4.58", time.Minute},
	}
	ids := make([]string, 0, len(seeds))
	for _, sd := range seeds {
		ids = append(ids, sd.id)
	}
	t.Cleanup(func() {
		_, _ = db.Pool().Exec(ctx, "DELETE FROM agents WHERE id = ANY($1::uuid[])", ids)
	})
	for _, sd := range seeds {
		if _, err := db.Pool().Exec(ctx, `
			INSERT INTO agents (id, hostname, os_type, agent_version, status, last_seen, enrolled_at, updated_at)
			VALUES ($1::uuid, $2, 'windows', $3, 'online', NOW() - $4::interval, NOW(), NOW())`,
			sd.id, sd.host, sd.ver, sd.seenAgo.String()); err != nil {
			t.Fatalf("seed agent %s: %v", sd.host, err)
		}
	}
	since := time.Now().Add(-15 * time.Minute)

	cases := []struct {
		name  string
		hosts []string
		want  int
	}{
		{"更新に失敗して前の版のまま", []string{"cv-stuck"}, 0},
		{"1.4.99 で固定", []string{"cv-pinned"}, 0},
		{"その版だがオフライン", []string{"cv-offline"}, 0},
		{"3 つが揃っても 0 台", []string{"cv-stuck", "cv-pinned", "cv-offline"}, 0},
		{"届いていてその版（大文字小文字も無視）", []string{"CV-Good", "cv-stuck"}, 1},
		{"カナリア以外は数えない", []string{"cv-stuck"}, 0},
	}
	for _, c := range cases {
		n, err := s.CountCanaryHostsOnVersion(ctx, c.hosts, "1.4.58", since)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if n != c.want {
			t.Errorf("%s: 台数 = %d, want %d", c.name, n, c.want)
		}
	}

	// カナリアが居ない・版が空は 0 ではなく誤り（「健全」に読み替えない）。
	if _, err := s.CountCanaryHostsOnVersion(ctx, nil, "1.4.58", since); err == nil {
		t.Error("カナリアが空なのに誤りを返しませんでした")
	}
	if _, err := s.CountCanaryHostsOnVersion(ctx, []string{"cv-good"}, " ", since); err == nil {
		t.Error("版が空なのに誤りを返しませんでした")
	}
}
