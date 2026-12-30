package scheduler

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
)

// 新しい IOC が 1 回に読む件数（maxNewIOCs）を超えても、全部が照合されること。
//
// 以前は最初の 1 回ぶんだけを読んで watermark を最後まで進めていたので、残りは
// 一度も当てられないまま「照合済み」になっていた。一括の取り込みは全部が同じ
// first_seen になるので、同じ時刻の中でページが切れる形で試す。
func TestAHuntCoversEveryNewIOCAcrossPages(t *testing.T) {
	for _, total := range []int{3, 4, 7} { // 端数あり・ちょうど割り切れる・3 ページ以上
		t.Run(fmt.Sprintf("%d件", total), func(t *testing.T) {
			h, pool, agent := huntFixture(t)
			ctx := context.Background()
			h.maxNewIOCs = 2
			tag := uuid.NewString()[:8]
			values := make([]string, total)
			for i := range values {
				values[i] = fmt.Sprintf("page%d-%s.example", i, tag)
				seedEventAt(t, pool, agent, "", "dns", `{"query":"`+values[i]+`"}`, time.Now().Add(-48*time.Hour))
			}
			refreshIOCValues(t, pool)
			// 1 文で入れるので first_seen は全部同じ。無効な IOC を間に挟む。
			if _, err := pool.Exec(ctx, `
				INSERT INTO ioc_entries (type, value, is_active, first_seen, severity)
				SELECT 'domain', v, true, NOW(), 5 FROM unnest($1::text[]) AS v
				UNION ALL SELECT 'domain', 'off-' || $2, false, NOW(), 5`, values, tag); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_, _ = pool.Exec(context.Background(), `DELETE FROM ioc_entries WHERE value LIKE '%' || $1 || '%'`, tag)
			})

			h.hunt(ctx)
			if n := retroAlertCount(t, pool, agent); n != total {
				t.Errorf("遡及アラート = %d, want %d（1 回に %d 件ずつ）", n, total, h.maxNewIOCs)
			}
			if h.next != nil {
				t.Errorf("読み切っていません: 続き = %+v", *h.next)
			}
		})
	}
}

// 途中のページを終えたとき、watermark は続きの位置の手前で止まること。続きと同じ
// 時刻の IOC がまだ残っているかもしれない。
func TestTheWatermarkStopsBeforeAnUnfinishedPage(t *testing.T) {
	h, pool, _ := huntFixture(t)
	ctx := context.Background()
	var start time.Time
	if err := pool.QueryRow(ctx, `SELECT last_hunted_at FROM ioc_hunt_state WHERE id = 1`).Scan(&start); err != nil {
		t.Fatal(err)
	}
	cutoff := start.Add(30 * time.Minute)
	early, late := start.Add(10*time.Minute), start.Add(50*time.Minute)
	for _, tc := range []struct {
		name   string
		cutoff *time.Time
		next   time.Time
		want   time.Time
	}{
		{"cutoff が無い", nil, early, start},
		{"続きが cutoff より前", &cutoff, early, early.Add(-time.Microsecond)},
		{"続きが cutoff より後", &cutoff, late, cutoff},
	} {
		h.window.cutoff = tc.cutoff
		h.advanceWatermarkBefore(ctx, iocCursor{at: tc.next})
		var got time.Time
		if err := pool.QueryRow(ctx, `SELECT last_hunted_at FROM ioc_hunt_state WHERE id = 1`).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if !got.Equal(tc.want) {
			t.Errorf("%s: watermark = %v, want %v", tc.name, got, tc.want)
		}
	}
}
