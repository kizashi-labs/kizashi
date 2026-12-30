package scheduler

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/store/dbtest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// 遡及の IOC 照合が事前集計（events_ioc_values_hourly、migration 619）を先に引く形。
// DB を使う試験は TEST_DATABASE_URL が無ければ skip する。**skip は「通った」ではない。**

func refreshIOCValues(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	if err := dbtest.RefreshCAGG(context.Background(), pool, "events_ioc_values_hourly",
		nil, time.Now().UTC().Truncate(time.Hour)); err != nil {
		t.Fatalf("refresh: %v", err)
	}
}

func seedEventAt(t *testing.T, pool *pgxpool.Pool, agentID, tenant, eventType, raw string, at time.Time) string {
	t.Helper()
	id := uuid.NewString()
	if _, err := pool.Exec(context.Background(), `
		INSERT INTO events (time, agent_id, event_type, raw_data, event_id, tenant_id)
		VALUES ($1, $2::uuid, $3, $4::jsonb, $5::uuid, NULLIF($6, '')::uuid)`,
		at, agentID, eventType, raw, id, tenant); err != nil {
		t.Fatalf("seed %s event: %v", eventType, err)
	}
	return id
}

// alertedEvents は、端末の遡及アラートがどのイベントに付いたかを返し、アラートを消す。
func alertedEvents(t *testing.T, pool *pgxpool.Pool, agentID string) []string {
	t.Helper()
	rows, err := pool.Query(context.Background(), `
		DELETE FROM alerts WHERE agent_id = $1::uuid AND source = 'retro_ioc'
		RETURNING substring(description from 'イベントID: ([0-9a-f-]{36})')`, agentID)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(ids)
	return ids
}

// 事前集計で絞った照合が、events を丸ごと読む照合と同じイベントに当たること。
func TestRetroWindowFindsTheSameEventsAsAFullScan(t *testing.T) {
	h, pool, agent := retroFixture(t)
	ctx := context.Background()
	const defaultTenant = "00000000-0000-0000-0000-000000000001"
	const otherTenant = "00000000-0000-0000-0000-0000000000b2"
	tag := uuid.NewString()[:8]
	now := time.Now().UTC()
	start := now.Add(-h.lookback)
	hour := now.Truncate(time.Hour)

	domain := "win-" + tag + ".example"
	long := strings.Repeat("あ", 300) + tag // 集計が持つ 255 文字を超える値
	longOther := strings.Repeat("あ", 300) + "x"
	hash := strings.Repeat("ab", 28) + tag

	// 窓の端・バケットの境目・未実体化の尻尾・離れた日に置く。
	for i, at := range []time.Time{
		start.Add(-time.Minute), // 窓の外
		start.Add(time.Minute),  // 先頭の端数
		hour.AddDate(0, 0, -20), // バケットの境目
		hour.AddDate(0, 0, -20).Add(-time.Microsecond),
		hour.AddDate(0, 0, -3).Add(17 * time.Minute),
		hour.Add(-2 * time.Hour),
		now.Add(-time.Second), // 尻尾
	} {
		for _, tenant := range []string{"", defaultTenant, otherTenant} {
			seedEventAt(t, pool, agent, tenant, "dns", `{"query":"WIN-`+strings.ToUpper(tag)+`.Example"}`, at)
		}
		seedEventAt(t, pool, agent, "", "dns", `{"query":"`+long+`"}`, at)
		seedEventAt(t, pool, agent, "", "dns", `{"query":"`+longOther+`"}`, at)
		// ポート 0 の通信も当てる（events_network_dest_hourly は外している）。
		seedEventAt(t, pool, agent, "", "network", `{"dst_ip":"2001:DB8::`+tag[:4]+`","dst_port":0}`, at)
		if i%3 != 1 {
			continue // ハッシュは 9 通りあるので、先頭の端数と離れた日だけに置く
		}
		for _, et := range []string{"process", "file", "image_load"} {
			for _, f := range []string{"sha256", "md5", "sha1"} {
				seedEventAt(t, pool, agent, "", et, `{"`+f+`":"`+strings.ToUpper(hash)+`"}`, at)
			}
		}
	}
	// 片方のテナントにしか無い 1 時間も置く（集計のテナントの条件を見る）。
	for i, tenant := range []string{defaultTenant, otherTenant} {
		seedEventAt(t, pool, agent, tenant, "dns", `{"query":"`+domain+`"}`, hour.AddDate(0, 0, -11-i))
	}
	refreshIOCValues(t, pool)

	w, err := h.planWindow(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !w.useCAGG {
		t.Fatalf("事前集計を使う割り方になりません: %+v", w)
	}

	type scan struct {
		eventType, field string
		lower            bool
		iocs             iocMeta
	}
	scans := []scan{
		{"dns", "query", true, iocMeta{domain: 5}},
		{"dns", "query", true, iocMeta{long: 5}},
		{"dns", "query", true, iocMeta{"nothing-" + domain: 5}},
		{"network", "dst_ip", false, iocMeta{"2001:DB8::" + tag[:4]: 5}},
		{"network", "dst_ip", false, iocMeta{"2001:db8::" + tag[:4]: 5}},
	}
	for _, et := range []string{"process", "file", "image_load"} {
		for _, f := range []string{"sha256", "md5", "sha1"} {
			scans = append(scans, scan{et, f, true, iocMeta{hash: 5}})
		}
	}
	hits := 0
	for _, limit := range []int{500, 4} {
		h.maxMatches = limit
		for i, s := range scans {
			// テナントの絞り込みと件数の上限は、3 テナント分を置いた先頭の 1 本で見る。
			tenants := []string{""}
			if i == 0 {
				tenants = []string{"", defaultTenant, otherTenant}
			} else if limit != 500 {
				continue
			}
			for _, tenant := range tenants {
				name := fmt.Sprintf("limit=%d #%d %s.%s tenant=%q", limit, i, s.eventType, s.field, tenant)
				run := func(w retroWindow) []string {
					h.window = w
					if _, ok := h.huntFieldInTenant(ctx, tenant, s.eventType, s.field, s.lower, s.iocs, s.iocs); !ok {
						t.Fatalf("%s: 未完了", name)
					}
					return alertedEvents(t, pool, agent)
				}
				full := run(retroWindow{start: w.start})
				narrowed := run(w)
				hits += len(full)
				if limit == 4 {
					// 同じ時刻のイベントが複数あるので、境目でどれが選ばれるかは
					// 決まっていない。数だけを比べる。
					if len(full) != len(narrowed) {
						t.Errorf("%s: 件数 %d, want %d", name, len(narrowed), len(full))
					}
					continue
				}
				if !slices.Equal(full, narrowed) {
					t.Errorf("%s: 当たったイベントが違います（丸ごと %d 件・絞り込み %d 件）", name, len(full), len(narrowed))
				}
			}
		}
	}
	if hits == 0 {
		t.Fatal("1 件も当たっていません。何も比べていません")
	}
}

// 値が出ていない IOC では、events を両端しか読まないこと（速くなる理由そのもの）。
func TestRetroWindowSkipsHoursWithoutTheValue(t *testing.T) {
	h, pool, agent := retroFixture(t)
	ctx := context.Background()
	hour := time.Now().UTC().Truncate(time.Hour)
	domain := "skip-" + uuid.NewString()[:8] + ".example"
	hit := hour.AddDate(0, 0, -9)
	seedEventAt(t, pool, agent, "", "dns", `{"query":"oldest.example"}`, hour.AddDate(0, 0, -31))
	seedEventAt(t, pool, agent, "", "dns", `{"query":"`+domain+`"}`, hit.Add(time.Minute))
	seedEventAt(t, pool, agent, "", "dns", `{"query":"newest.example"}`, hour.Add(-2*time.Hour))
	refreshIOCValues(t, pool)
	w, err := h.planWindow(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !w.useCAGG {
		t.Fatalf("事前集計を使う割り方になりません: %+v", w)
	}
	got, err := h.rangesFor(ctx, w, "", "dns", "query", []string{domain})
	if err != nil {
		t.Fatal(err)
	}
	var total time.Duration
	found := false
	for _, r := range got {
		to := time.Now()
		if r.to != nil {
			to = *r.to
		}
		total += to.Sub(r.from)
		found = found || r.from.Equal(hit)
	}
	if !found {
		t.Errorf("値が出た 1 時間が範囲にありません: %v", got)
	}
	if total > 8*time.Hour {
		t.Errorf("events を %v ぶん読みます。両端と、値が出た 1 時間だけのはず", total)
	}
}

// 既に集計済みの時間帯へ後から届いたイベントを、watermark を進めて取りこぼさないこと。
func TestALateEventIsNotLostToTheWatermark(t *testing.T) {
	h, pool, agent := huntFixture(t)
	ctx := context.Background()
	hour := time.Now().UTC().Truncate(time.Hour)
	seedEventAt(t, pool, agent, "", "dns", `{"query":"oldest.example"}`, hour.AddDate(0, 0, -31))
	seedEventAt(t, pool, agent, "", "dns", `{"query":"newest.example"}`, hour.Add(-2*time.Hour))
	refreshIOCValues(t, pool)

	// refresh の後に、2 日前の時刻のイベントと、それに当たる IOC が届く。
	domain := "late-" + uuid.NewString()[:8] + ".example"
	seedEventAt(t, pool, agent, "", "dns", `{"query":"`+domain+`"}`, hour.AddDate(0, 0, -2))
	var firstSeen time.Time
	if err := pool.QueryRow(ctx, `
		INSERT INTO ioc_entries (type, value, is_active, first_seen, severity)
		VALUES ('domain', $1, true, NOW(), 5) RETURNING first_seen`, domain).Scan(&firstSeen); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM ioc_entries WHERE value = $1`, domain)
	})

	h.hunt(ctx)
	if !h.window.useCAGG {
		t.Fatalf("事前集計を使う割り方になりません: %+v", h.window)
	}
	var wm time.Time
	if err := pool.QueryRow(ctx, `SELECT last_hunted_at FROM ioc_hunt_state WHERE id = 1`).Scan(&wm); err != nil {
		t.Fatal(err)
	}
	if !wm.Before(firstSeen) {
		t.Fatalf("watermark（%v）が、集計の更新より新しい IOC（%v）を越えました", wm, firstSeen)
	}

	refreshIOCValues(t, pool)
	h.hunt(ctx)
	if n := retroAlertCount(t, pool, agent); n != 1 {
		t.Errorf("次の回の遡及アラート = %d, want 1", n)
	}
	h.hunt(ctx)
	if n := retroAlertCount(t, pool, agent); n != 1 {
		t.Errorf("もう一度当てた後の遡及アラート = %d, want 1（重複）", n)
	}
}

// watermark は戻らず、cutoff が無い回は動かないこと。
func TestTheWatermarkOnlyMovesForwardToTheCutoff(t *testing.T) {
	h, pool, _ := huntFixture(t)
	ctx := context.Background()
	read := func() (wm time.Time) {
		if err := pool.QueryRow(ctx, `SELECT last_hunted_at FROM ioc_hunt_state WHERE id = 1`).Scan(&wm); err != nil {
			t.Fatal(err)
		}
		return wm
	}
	before := read()
	h.advanceWatermark(ctx)
	if !read().Equal(before) {
		t.Error("cutoff が無いのに watermark が動きました")
	}
	past, next := before.Add(-time.Hour), before.Add(10*time.Minute)
	h.window.cutoff = &past
	h.advanceWatermark(ctx)
	if !read().Equal(before) {
		t.Error("watermark が戻りました")
	}
	h.window.cutoff = &next
	h.advanceWatermark(ctx)
	if !read().Equal(next) {
		t.Errorf("watermark = %v, want %v", read(), next)
	}
}

// 事前集計を使う回の cutoff は refresh の開始時刻で決まり、分からなければ無いこと。
func TestTheCutoffFollowsTheLastRefresh(t *testing.T) {
	h, pool, agent := retroFixture(t)
	ctx := context.Background()
	hour := time.Now().UTC().Truncate(time.Hour)
	seedEventAt(t, pool, agent, "", "dns", `{"query":"oldest.example"}`, hour.AddDate(0, 0, -31))
	seedEventAt(t, pool, agent, "", "dns", `{"query":"newest.example"}`, hour.Add(-2*time.Hour))
	refreshIOCValues(t, pool)

	refreshed := time.Now().Add(-40 * time.Minute)
	for _, tc := range []struct {
		name string
		at   *time.Time
	}{{"成功している", &refreshed}, {"走行中か失敗", nil}} {
		h.refreshLookup = func(context.Context) (*time.Time, error) { return tc.at, nil }
		w, err := h.planWindow(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !w.useCAGG {
			t.Fatalf("事前集計を使う割り方になりません: %+v", w)
		}
		switch {
		case tc.at == nil && w.cutoff != nil:
			t.Errorf("%s: cutoff = %v, want 無し", tc.name, *w.cutoff)
		case tc.at != nil && (w.cutoff == nil || !w.cutoff.Equal(tc.at.Add(-retroWatermarkMargin))):
			t.Errorf("%s: cutoff = %v, want %v", tc.name, w.cutoff, tc.at.Add(-retroWatermarkMargin))
		}
	}
	// 実際の問い合わせが DB に通ること（値は定期ジョブが走ったかによる）。
	if _, err := h.lastRefreshStart(ctx); err != nil {
		t.Error(err)
	}
}

func TestHunterCutoffIsTheEarlierOfPassAndRefresh(t *testing.T) {
	now := time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC)
	if got := hunterCutoff(now, now.Add(-40*time.Minute)); !got.Equal(now.Add(-45 * time.Minute)) {
		t.Errorf("refresh の開始から余裕を引いた時刻のはず: %v", got)
	}
	if got := hunterCutoff(now, now.Add(time.Minute)); !got.Equal(now.Add(-5 * time.Minute)) {
		t.Errorf("照合の開始より先へは進めないはず: %v", got)
	}
}

func TestMergeRangesJoinsNeighboursNewestFirst(t *testing.T) {
	at := func(h, m int) time.Time { return time.Date(2026, 12, 1, h, m, 0, 0, time.UTC) }
	w := retroWindow{start: at(1, 30), headEnd: at(2, 0), liveFrom: at(12, 0), useCAGG: true}
	got := mergeRanges(w, []time.Time{at(11, 0), at(8, 0), at(7, 0), at(2, 0)})
	want := [][2]time.Time{{at(11, 0)}, {at(7, 0), at(9, 0)}, {at(1, 30), at(3, 0)}}
	if len(got) != len(want) {
		t.Fatalf("範囲 = %v", got)
	}
	for i, r := range got {
		if !r.from.Equal(want[i][0]) || (r.to == nil) != want[i][1].IsZero() || (r.to != nil && !r.to.Equal(want[i][1])) {
			t.Errorf("%d 番目 = %v, want %v", i, r, want[i])
		}
	}
}

// 範囲は [from, to)。はみ出して読むと、隣の範囲と二重に数えて件数の上限を早く使い切る。
func TestHuntRangeReadsExactlyItsRange(t *testing.T) {
	h, pool, agent := retroFixture(t)
	h.batch = newAlertNotifyBatch(nil, "test", "test", 1)
	domain := "range-" + uuid.NewString()[:8] + ".example"
	from := time.Now().UTC().Truncate(time.Hour).AddDate(0, 0, -5)
	to := from.Add(time.Hour)
	for _, at := range []time.Time{from.Add(-time.Microsecond), from, to.Add(-time.Microsecond), to} {
		seedEventAt(t, pool, agent, "", "dns", `{"query":"`+domain+`"}`, at)
	}
	iocs := iocMeta{domain: 5}
	_, matched, ok := h.huntRange(context.Background(), timeRange{from: from, to: &to}, 500, "", "dns", "query", true, []string{domain}, iocs)
	if !ok || matched != 2 {
		t.Errorf("一致 = %d（ok=%v）, want 2（両端のうち from だけを含む）", matched, ok)
	}
}
