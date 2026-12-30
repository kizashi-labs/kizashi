package behavioral

import (
	"strings"
	"testing"
	"time"
)

// 窓の割り方（台帳 P4-40）。どの分岐でも答えは同じで、違うのは速さだけ ——
// それを DB で確かめるのは hourly_split_db_test.go。ここは割り方そのもの。
func TestMakeHourlySplit(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 20, 0, 0, time.UTC)
	start := time.Date(2026, 11, 10, 12, 20, 0, 0, time.UTC) // 端数あり
	tp := func(t time.Time) *time.Time { return &t }

	t.Run("端が無ければ events だけ", func(t *testing.T) {
		s := makeHourlySplit(nil, nil, now, start)
		if s.useCAGG {
			t.Fatalf("実体化された範囲が無いのに CAGG を使っています: %+v", s)
		}
	})

	t.Run("ふつうは 3 分割。端数は次の時刻まで events", func(t *testing.T) {
		wm := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
		s := makeHourlySplit(tp(wm), tp(start.AddDate(0, -2, 0)), now, start)
		if !s.useCAGG {
			t.Fatalf("CAGG を使っていません: %+v", s)
		}
		// ★`bucket >= 窓の先頭` で切ると 12:20〜13:00 が落ち、丸ごと入れると
		// 12:00〜12:20 を窓の外から数える。
		if want := time.Date(2026, 11, 10, 13, 0, 0, 0, time.UTC); !s.headEnd.Equal(want) {
			t.Errorf("headEnd = %v, want %v", s.headEnd, want)
		}
		if !s.liveFrom.Equal(wm) {
			t.Errorf("liveFrom = %v, want 透かし %v", s.liveFrom, wm)
		}
	})

	t.Run("窓の先頭が時刻ちょうどなら端数は無い", func(t *testing.T) {
		at := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
		s := makeHourlySplit(tp(now.Truncate(time.Hour)), tp(at.AddDate(0, -1, 0)), now, at)
		if !s.headEnd.Equal(at) {
			t.Errorf("headEnd = %v, want %v", s.headEnd, at)
		}
	})

	t.Run("実体化の古い端が窓の中なら、そこまでは events", func(t *testing.T) {
		// 初回の実体化は新しい側から進む。古い端を見ないと窓の前半が
		// どちらの枝にも入らない（ueba で窓の 51% が落ちた形）。
		oldest := time.Date(2026, 11, 25, 9, 0, 0, 0, time.UTC)
		s := makeHourlySplit(tp(now.Truncate(time.Hour)), tp(oldest), now, start)
		if !s.useCAGG || !s.headEnd.Equal(oldest) {
			t.Errorf("headEnd = %v (useCAGG=%v), want 古い端 %v", s.headEnd, s.useCAGG, oldest)
		}
	})

	t.Run("更新が止まっていれば events だけ", func(t *testing.T) {
		wm := now.Add(-hourlyMaxStaleness - time.Minute)
		s := makeHourlySplit(tp(wm), tp(start.AddDate(0, -1, 0)), now, start)
		if s.useCAGG {
			t.Errorf("透かしが %v 前なのに CAGG を使っています", now.Sub(wm))
		}
	})

	t.Run("構造上の遅れ（3 時間強）では CAGG を使う", func(t *testing.T) {
		// 10:48 の refresh は 08:00 までしか実体化しない。11:17 に測ると 3h17m。
		wm := now.Add(-3*time.Hour - 17*time.Minute)
		s := makeHourlySplit(tp(wm), tp(start.AddDate(0, -1, 0)), now, start)
		if !s.useCAGG {
			t.Errorf("ふつうの遅れ %v で events に戻っています（P4-40 の山が戻る）", now.Sub(wm))
		}
	})

	t.Run("透かしが端数より前なら events だけ", func(t *testing.T) {
		s := makeHourlySplit(tp(start), tp(start.AddDate(0, -1, 0)), start.Add(time.Hour), start)
		if s.useCAGG {
			t.Errorf("CAGG の寄与が無いのに使っています: %+v", s)
		}
	})
}

// SQL の $n と引数の数が合っていること。合わないと実行時にだけ落ちる。
// ★events だけのときは events_hourly を書かない（表が無い・権限が無い環境で
// ベースラインごと落ちないように）。
func TestHourlySQLMatchesArgs(t *testing.T) {
	cagg := hourlySplit{useCAGG: true}
	raw := hourlySplit{}
	for name, f := range map[string]func(hourlySplit) string{
		"activityTotalsSQL": activityTotalsSQL,
		"heatmapSQL":        heatmapSQL,
	} {
		for _, s := range []hourlySplit{cagg, raw} {
			q := f(s)
			n := len(hourlyArgs("a", s))
			if !strings.Contains(q, "$"+string(rune('0'+n))) || strings.Contains(q, "$"+string(rune('0'+n+1))) {
				t.Errorf("%s(useCAGG=%v): 引数 %d 個と $n が合いません:\n%s", name, s.useCAGG, n, q)
			}
			if !s.useCAGG && strings.Contains(q, "events_hourly") {
				t.Errorf("%s: events だけで読むはずが events_hourly を参照しています", name)
			}
			if s.useCAGG && !strings.Contains(q, "events_hourly") {
				t.Errorf("%s: CAGG を使うはずが events_hourly を参照していません", name)
			}
		}
	}
}
