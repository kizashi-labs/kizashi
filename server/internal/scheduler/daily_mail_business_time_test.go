package scheduler

import (
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// 朝 8 時の便が、サーバの時計（UTC）の 8 時＝日本の 17 時に出ていた
// （2026-12-29 実測）。時刻の計算そのものは businesstz の試験が見るので、
// ここでは 2 つの便がそれを使い、UTC の一日に戻っていないことを見る。
func TestDailyMailsUseBusinessTime(t *testing.T) {
	for _, f := range []string{"daily_briefing_scheduler.go", "digest_scheduler.go"} {
		src, err := srcscan.ReadCode(f)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(src, "businesstz.NextDaily(") {
			t.Errorf("%s: 送信時刻を業務の時間帯で決めていません", f)
		}
		for _, bad := range []string{"now.Location()", "CURRENT_DATE"} {
			if strings.Contains(src, bad) {
				t.Errorf("%s: %s を使っています。サーバや DB の時計（UTC）で一日を区切ります", f, bad)
			}
		}
	}
}
