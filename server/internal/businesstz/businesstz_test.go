package businesstz

import (
	"testing"
	"time"
)

func at(t *testing.T, s string) time.Time {
	t.Helper()
	v, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestNameFallsBackToTokyo(t *testing.T) {
	for in, want := range map[string]string{"": "Asia/Tokyo", "Mars/Olympus": "Asia/Tokyo", "UTC": "UTC"} {
		t.Setenv(EnvVar, in)
		if got := Name(); got != want {
			t.Errorf("%s=%q → %q, want %q", EnvVar, in, got, want)
		}
	}
}

// 時計が UTC のサーバで「朝 8 時」が 17 時になっていた件。
func TestNextDailyIsInBusinessTime(t *testing.T) {
	t.Setenv(EnvVar, "")
	for _, c := range []struct{ now, want string }{
		{"2026-12-29T08:13:34Z", "2026-12-29T23:00:00Z"}, // 17:13 JST → 翌朝 8 時
		{"2026-12-29T22:59:59Z", "2026-12-29T23:00:00Z"}, // 7:59 JST → 1 秒後
		{"2026-12-29T23:00:00Z", "2026-12-30T23:00:00Z"}, // ちょうど 8 時 → 次は翌日
		{"2026-12-31T23:30:00Z", "2027-01-01T23:00:00Z"}, // 月と年をまたぐ
	} {
		if got := NextDaily(at(t, c.now), 8, Location()); !got.Equal(at(t, c.want)) {
			t.Errorf("NextDaily(%s) = %s, want %s", c.now, got.UTC().Format(time.RFC3339), c.want)
		}
	}
}

func TestNextDailyKeepsTheHourAcrossDST(t *testing.T) {
	t.Setenv(EnvVar, "America/New_York")
	// 2026-03-08 に夏時間が始まる。24 時間を足すと 9 時になる。
	got := NextDaily(at(t, "2026-03-07T14:00:00Z"), 8, Location())
	if want := at(t, "2026-03-08T12:00:00Z"); !got.Equal(want) {
		t.Errorf("got %s, want %s", got.UTC(), want)
	}
}

func TestStartOfDayIsTheBusinessMidnight(t *testing.T) {
	t.Setenv(EnvVar, "")
	// 12-30 08:00 JST。UTC ではまだ 12-29。
	got := StartOfDay(at(t, "2026-12-29T23:00:00Z"), Location())
	if want := at(t, "2026-12-29T15:00:00Z"); !got.Equal(want) {
		t.Errorf("got %s, want %s", got.UTC(), want)
	}
}
