package scheduler

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"testing"
	"time"
)

// fakeAlerts は保持期間の対象（消してよい id）を持つ、DB の代わり。
type fakeAlerts struct {
	eligible map[string]bool
	fetches  int
	batches  [][]string
	sleeps   int
	// failAfter > 0 なら、その番目の刻み（1 始まり）で DELETE を失敗させる。
	failAfter int
}

func newFakeAlerts(n int) *fakeAlerts {
	f := &fakeAlerts{eligible: map[string]bool{}}
	for i := 0; i < n; i++ {
		f.eligible[fmt.Sprintf("id-%05d", i)] = true
	}
	return f
}

func (f *fakeAlerts) deleter(batch, round int) batchedDelete {
	return batchedDelete{
		batch: batch,
		round: round,
		pause: time.Millisecond,
		fetch: func(_ context.Context, limit int) ([]string, error) {
			f.fetches++
			var ids []string
			for id := range f.eligible {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			if len(ids) > limit {
				ids = ids[:limit]
			}
			return ids, nil
		},
		delete: func(_ context.Context, ids []string) (int64, error) {
			f.batches = append(f.batches, append([]string(nil), ids...))
			if f.failAfter > 0 && len(f.batches) == f.failAfter {
				return 0, errors.New("deadlock detected")
			}
			var n int64
			for _, id := range ids {
				if f.eligible[id] {
					delete(f.eligible, id)
					n++
				}
			}
			return n, nil
		},
		sleep: func(ctx context.Context, _ time.Duration) error {
			f.sleeps++
			return ctx.Err()
		},
	}
}

// 保持期間の DELETE を 1 文で流さず、小さな刻みで、id の昇順に消すこと。
// 刻みの間は空けること。走査（fetch）は刻みの数ではなく周の数だけで済むこと
// —— alerts には updated_at の索引が無く、fetch は毎回 Seq Scan になる。
func TestRetentionDeletesInSmallOrderedBatches(t *testing.T) {
	f := newFakeAlerts(2_500)
	got, err := f.deleter(100, 1_000).run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got != 2_500 || len(f.eligible) != 0 {
		t.Fatalf("消した件数 %d・残り %d（2500 件を全部消すはず）", got, len(f.eligible))
	}
	if len(f.batches) != 25 {
		t.Errorf("刻みの数: want 25（100 件ずつ）, got %d", len(f.batches))
	}
	for i, b := range f.batches {
		if len(b) > 100 {
			t.Errorf("刻み %d が %d 件ある（上限 100）", i, len(b))
		}
		if !sort.StringsAreSorted(b) {
			t.Errorf("刻み %d が id の昇順でない", i)
		}
		if i > 0 && f.batches[i-1][len(f.batches[i-1])-1] >= b[0] {
			t.Errorf("刻み %d が前の刻みより後ろの id から始まっていない", i)
		}
	}
	if f.sleeps != len(f.batches)-1 {
		t.Errorf("刻みの間の待ち: want %d, got %d", len(f.batches)-1, f.sleeps)
	}
	// 1000 件ずつ 3 周（1000, 1000, 500）。刻み 25 回に対して走査は 3 回。
	if f.fetches != 3 {
		t.Errorf("走査の回数: want 3, got %d（刻みごとに走査すると全表を何度も読む）", f.fetches)
	}
}

func TestRetentionDeleteNothingToDo(t *testing.T) {
	f := newFakeAlerts(0)
	got, err := f.deleter(100, 1_000).run(context.Background())
	if err != nil || got != 0 {
		t.Fatalf("got %d, err %v", got, err)
	}
	if f.fetches != 1 || len(f.batches) != 0 {
		t.Errorf("対象が無いのに走査 %d 回・刻み %d 回", f.fetches, len(f.batches))
	}
}

// 途中で落ちたら止まり、それまでに消した件数を返すこと（ログに残すため）。
func TestRetentionDeleteStopsOnErrorAndReportsProgress(t *testing.T) {
	f := newFakeAlerts(500)
	f.failAfter = 3
	got, err := f.deleter(100, 1_000).run(context.Background())
	if err == nil {
		t.Fatal("失敗を握りつぶしている")
	}
	if got != 200 {
		t.Errorf("失敗までに消した件数: want 200, got %d", got)
	}
	if len(f.batches) != 3 {
		t.Errorf("失敗の後も刻みを流している: %d 回", len(f.batches))
	}
}

// 引いた id が 1 件も DELETE の述語に当たらない（引いた直後に全部開き直された）
// とき、同じ id を引き直して永久に回らないこと。
func TestRetentionDeleteDoesNotSpinWhenNothingMatches(t *testing.T) {
	f := newFakeAlerts(1_000)
	d := f.deleter(100, 1_000)
	d.delete = func(_ context.Context, ids []string) (int64, error) {
		f.batches = append(f.batches, ids)
		return 0, nil
	}
	got, err := d.run(context.Background())
	if err != nil || got != 0 {
		t.Fatalf("got %d, err %v", got, err)
	}
	if f.fetches != 1 {
		t.Errorf("1 件も消せなかった周の後に走査を続けている: %d 回", f.fetches)
	}
}

// 止める指示（ctx）が来たら、刻みの間で止まること。api の入れ替えを待たせない。
func TestRetentionDeleteStopsOnContextCancel(t *testing.T) {
	f := newFakeAlerts(1_000)
	ctx, cancel := context.WithCancel(context.Background())
	d := f.deleter(100, 1_000)
	inner := d.delete
	d.delete = func(ctx context.Context, ids []string) (int64, error) {
		n, err := inner(ctx, ids)
		if len(f.batches) == 2 {
			cancel()
		}
		return n, err
	}
	got, err := d.run(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err: want context.Canceled, got %v", err)
	}
	if got != 200 || len(f.batches) != 2 {
		t.Errorf("止めた後も消している: 件数 %d・刻み %d", got, len(f.batches))
	}
}
