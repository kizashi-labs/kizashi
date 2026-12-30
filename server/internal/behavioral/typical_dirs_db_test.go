package behavioral

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// ─── 典型ディレクトリは「回数の上位 20」（2026-12-10 利用者の判断、台帳 P4-40） ──
//
// TEST_DATABASE_URL が無ければ skip する（hsPool）。**skip は「通った」ではない。**
//
// 以前は名前順の先頭 20 件を返していた。名前の早いディレクトリを回数の少ない側に、
// 遅いディレクトリを回数の多い側に置き、名前順なら入るが回数順なら入らない形にする。
func TestTypicalDirsAreTopByCount(t *testing.T) {
	pool := hsPool(t)
	e := NewEngine(pool)
	ctx := context.Background()
	agent := hsAgent(t, pool)
	now := time.Now().UTC()

	put := func(path string, n int) {
		t.Helper()
		if _, err := pool.Exec(ctx, `
			INSERT INTO events_raw (time, agent_id, event_type, raw_data)
			SELECT $2::timestamptz + make_interval(secs => i), $1::uuid, 'file',
			       jsonb_build_object('path', $3::text)
			  FROM generate_series(0, $4::int - 1) AS i`,
			agent, now.Add(-24*time.Hour), path, n); err != nil {
			t.Fatalf("events_raw の seed: %v", err)
		}
	}
	// 名前の早い 25 個（/a00/ … /a24/）は 1 回ずつ。
	for i := 0; i < 25; i++ {
		put(fmt.Sprintf("/a%02d/f.txt", i), 1)
	}
	// 名前の遅い 21 個（/z00/ … /z20/）は 100〜80 回。/z21/ は 1 回。
	for i := 0; i < 21; i++ {
		put(fmt.Sprintf("/z%02d/f.txt", i), 100-i)
	}
	put("/z21/f.txt", 1)
	// Windows の区切りと、ディレクトリ部分の無いパス（枠を取らないこと）。
	put(`C:\Windows\System32\a.dll`, 90)
	put("no-dir-at-all", 500)
	// 窓の外は数えない。
	if _, err := pool.Exec(ctx, `
		INSERT INTO events_raw (time, agent_id, event_type, raw_data)
		SELECT $2::timestamptz, $1::uuid, 'file', jsonb_build_object('path', '/old/f.txt')
		  FROM generate_series(1, 1000)`, agent, now.AddDate(0, 0, -40)); err != nil {
		t.Fatal(err)
	}

	got, err := buildTypicalDirs(ctx, e, agent, now.AddDate(0, 0, -30))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 20 {
		t.Fatalf("20 件ではありません: %d 件 %v", len(got), got)
	}
	// 1 位は /z00/（100 回）。C:\Windows\System32\（90 回）が入り、そのぶん
	// /z19/（81 回）と /z20/（80 回）が落ちる。
	if got[0] != "/z00/" {
		t.Errorf("1 位が /z00/ ではありません: %v", got)
	}
	seen := map[string]bool{}
	for _, d := range got {
		seen[d] = true
		if d == "" || d == "/old/" || d == "/z21/" || d == "/z19/" || d == "/z20/" || d[:2] == "/a" {
			t.Errorf("入るべきでないディレクトリが入りました: %q（%v）", d, got)
		}
	}
	if !seen[`C:\Windows\System32\`] {
		t.Errorf("Windows の区切りのディレクトリが落ちました: %v", got)
	}
}
