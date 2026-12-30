package scheduler

import (
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/store"
)

// ─── 端末ごとの健全性: 材料の書き出し（DB 不要） ─────────────────────────
//
// 判定そのものは deploy/prometheus/tests/endpoint-health.test.yml（promtool）が
// 見る。ここは「何を出し、何を出さないか」—— 出し方を誤ると、ルールが
// 正しくても鳴らない・鳴りすぎる。

// countSeries と valueOf は prometheus/testutil の代わり。testutil は go.mod に
// 無い依存（kylelemons/godebug）を引き込むので使わない。
func countSeries(c prometheus.Collector) int {
	ch := make(chan prometheus.Metric, 256)
	c.Collect(ch)
	close(ch)
	n := 0
	for range ch {
		n++
	}
	return n
}

func valueOf(t *testing.T, g prometheus.Gauge) float64 {
	t.Helper()
	var m dto.Metric
	if err := g.Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetGauge().GetValue()
}

func sampleEndpointHealth() *store.EndpointHealth {
	now := time.Date(2026, 9, 29, 10, 34, 0, 0, time.UTC)
	return &store.EndpointHealth{
		WindowEnd: time.Date(2026, 9, 29, 9, 0, 0, 0, time.UTC),
		Heartbeats: []store.EndpointHeartbeat{
			{Host: "win-endpoint-01", OSType: "windows", Version: "1.4.20", Watchdog: true, LastSeen: now},
			{Host: "ip-10-0-0-11", OSType: "linux", Version: "1.4.20", Watchdog: false, LastSeen: now.Add(-3 * time.Hour)},
		},
		Volumes: []store.EndpointEventVolume{
			{Host: "win-endpoint-01", EventType: "file", Recent: 0, BaselineMin: 4886, BaselineDays: 7},
			// 基準日が 1 日しかない（RHEL 機は 9/28 に登録された）
			{Host: "ip-10-0-0-11", EventType: "file", Recent: 3, BaselineMin: 364, BaselineDays: 1},
		},
	}
}

func TestPublishEndpointHealthExportsPerHost(t *testing.T) {
	publishEndpointHealth(sampleEndpointHealth())
	t.Cleanup(func() { publishEndpointHealth(nil) })

	if got := valueOf(t, metrics.EndpointLastSeen.WithLabelValues(
		"ip-10-0-0-11", "linux", "1.4.20", "false")); got == 0 {
		t.Error("ウォッチドッグの無い端末の最終受信が出ていません（watchdog=\"false\" のラベルで）")
	}
	if got := valueOf(t, metrics.EndpointEventsRecent.WithLabelValues("win-endpoint-01", "file")); got != 0 {
		t.Errorf("0 件の種別は 0 として出すこと（出さないと 0 件を判定できない）: %v", got)
	}
	if n := countSeries(metrics.EndpointEventsRecent); n != 2 {
		t.Errorf("recent は基準日数に関わらず全組を出す: %d 系列", n)
	}
	if got := valueOf(t, metrics.EndpointEventsBaselineMin.WithLabelValues("win-endpoint-01", "file")); got != 4886 {
		t.Errorf("基準の最小値: %v", got)
	}
	if got := valueOf(t, metrics.EndpointHealthWindowEnd.WithLabelValues("events_hourly")); got != float64(time.Date(2026, 9, 29, 9, 0, 0, 0, time.UTC).Unix()) {
		t.Errorf("窓の終わり: %v", got)
	}
}

// 基準日が足りない組は基準を出さない。1 日分の「最小値」はその日の偶然で、
// それと比べて鳴らすと、登録したばかりの端末が毎回誤報を出す。
func TestPublishEndpointHealthWithholdsThinBaselines(t *testing.T) {
	publishEndpointHealth(sampleEndpointHealth())
	t.Cleanup(func() { publishEndpointHealth(nil) })

	if n := countSeries(metrics.EndpointEventsBaselineMin); n != 1 {
		t.Fatalf("基準は日数の足りる 1 組だけのはず: %d 系列", n)
	}
}

// 読めなかった回は全部消す。前の値を残すと最終受信が止まったまま古びて、
// **読み取りの失敗が全端末の「受信途絶」にすり替わる。**
func TestPublishEndpointHealthNilClearsEverything(t *testing.T) {
	publishEndpointHealth(sampleEndpointHealth())
	publishEndpointHealth(nil)

	for name, n := range map[string]int{
		"last_seen":  countSeries(metrics.EndpointLastSeen),
		"recent":     countSeries(metrics.EndpointEventsRecent),
		"baseline":   countSeries(metrics.EndpointEventsBaselineMin),
		"window_end": countSeries(metrics.EndpointHealthWindowEnd),
	} {
		if n != 0 {
			t.Errorf("%s が %d 系列残っています", name, n)
		}
	}
}

// 前回いた端末が今回いなければ、その系列は消える（退役した端末で永久に
// HeartbeatLost が鳴らないように）。
func TestPublishEndpointHealthDropsVanishedHosts(t *testing.T) {
	publishEndpointHealth(sampleEndpointHealth())
	t.Cleanup(func() { publishEndpointHealth(nil) })

	next := sampleEndpointHealth()
	next.Heartbeats = next.Heartbeats[:1]
	publishEndpointHealth(next)
	if n := countSeries(metrics.EndpointLastSeen); n != 1 {
		t.Errorf("消えた端末の系列が残っています: %d 系列", n)
	}
}

// 窓が無い（直近 3 日に集計が 1 件も無い）ときは件数を出さない。出すと
// 全種別 0 件に読まれる。window_end も出さず、absent() に鳴らせる。
func TestPublishEndpointHealthNoWindowPublishesNoCounts(t *testing.T) {
	h := sampleEndpointHealth()
	h.WindowEnd = time.Time{}
	publishEndpointHealth(h)
	t.Cleanup(func() { publishEndpointHealth(nil) })

	if n := countSeries(metrics.EndpointEventsRecent); n != 0 {
		t.Errorf("窓が無いのに件数を %d 系列出しています", n)
	}
	if n := countSeries(metrics.EndpointHealthWindowEnd); n != 0 {
		t.Errorf("窓が無いのに window_end を出しています")
	}
	if n := countSeries(metrics.EndpointLastSeen); n != 2 {
		t.Errorf("最終受信は窓と関係なく出すこと: %d 系列", n)
	}
}
