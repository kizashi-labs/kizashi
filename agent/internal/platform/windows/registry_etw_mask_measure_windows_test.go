//go:build windows

package windows

import (
	"context"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/edr-platform/agent/internal/collector"
	etw "github.com/edr-platform/agent/internal/platform/windows/etw"
	"golang.org/x/sys/windows"
)

// TestRegistryETWMaskCostLive は購読マスクの値段を測る（測定用。既定では走らない）。
//
//	EDR_ETW_MEASURE=1 go test ./internal/platform/windows/ -run RegistryETWMaskCostLive -v
//
// 管理者で実行すること。同じ負荷（`reg query HKLM\SOFTWARE /s` を並列に回す。
// Inspector の棚卸しと同じ「読み取りばかり」の形）の下で、全ビットの購読と
// registryMatchAnyKeyword の購読を交互に張り、次を出す:
//
//   - 届いた件数（コールバックに入った件数）
//   - セッション自身の EventsLost / RealTimeBuffersLost（ControlTraceW）
//   - この試験プロセスの CPU（＝消費側。負荷は別プロセス）
//
// 本番と同じ etw パッケージ・同じ handleETWEvent を通す。
func TestRegistryETWMaskCostLive(t *testing.T) {
	if os.Getenv("EDR_ETW_MEASURE") != "1" {
		t.Skip("measurement only: set EDR_ETW_MEASURE=1 and run as administrator")
	}
	window := 20 * time.Second
	if v := os.Getenv("EDR_ETW_MEASURE_SEC"); v != "" {
		if d, err := time.ParseDuration(v + "s"); err == nil {
			window = d
		}
	}
	masks := []struct {
		name string
		mask uint64
	}{
		{"all", 0xFFFFFFFFFFFFFFFF},
		{"narrow", registryMatchAnyKeyword},
	}
	for round := 0; round < 2; round++ {
		order := masks
		if round == 1 {
			order = []struct {
				name string
				mask uint64
			}{masks[1], masks[0]}
		}
		for _, m := range order {
			r := measureRegistryMask(t, m.mask, window)
			t.Logf("round=%d mask=%-6s delivered=%d (%.0f/s) events_lost=%d rt_buffers_lost=%d cpu=%v (%.1f%% of one core) per_event=%.2fus",
				round+1, m.name, r.delivered, float64(r.delivered)/window.Seconds(),
				r.eventsLost, r.rtLost, r.cpu, 100*r.cpu.Seconds()/window.Seconds(),
				perEventMicros(r.cpu, r.delivered))
		}
	}
}

type registryMaskResult struct {
	delivered          uint64
	eventsLost, rtLost uint32
	cpu                time.Duration
}

func perEventMicros(cpu time.Duration, n uint64) float64 {
	if n == 0 {
		return 0
	}
	return float64(cpu.Microseconds()) / float64(n)
}

func measureRegistryMask(t *testing.T, mask uint64, window time.Duration) registryMaskResult {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	prov, err := etw.ParseProvider(kernelRegistryGUID)
	if err != nil {
		t.Fatal(err)
	}
	prov.MatchAnyKeyword = mask
	prov.EnableLevel = 0xFF
	session := etw.NewRealTimeSession("EDR-Agent-RegistryMeasure")
	if err := session.EnableProvider(prov); err != nil {
		_ = session.Stop()
		t.Fatalf("enable provider (administrator?): %v", err)
	}
	defer session.Stop()

	out := make(chan collector.RegistryEvent, 1<<16)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-out:
			}
		}
	}()
	c := NewETWRegistryCollector()
	c.out = out
	var delivered atomic.Uint64
	consumer := etw.NewRealTimeConsumer(ctx).FromSessions(session)
	consumer.EventCallback = func(e *etw.Event) error {
		delivered.Add(1)
		c.handleETWEvent(e)
		return nil
	}
	if err := consumer.Start(); err != nil {
		t.Fatalf("start consumer: %v", err)
	}
	defer consumer.Stop()

	time.Sleep(time.Second) // 張った直後の揺れを窓に入れない
	startN := delivered.Load()
	startCPU := processCPU(t)

	var wg sync.WaitGroup
	loadCtx, stopLoad := context.WithTimeout(ctx, window)
	defer stopLoad()
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for loadCtx.Err() == nil {
				cmd := exec.CommandContext(loadCtx, "reg.exe", "query", `HKLM\SOFTWARE`, "/s")
				_ = cmd.Run()
			}
		}()
	}
	wg.Wait()

	n := delivered.Load() - startN
	cpu := processCPU(t) - startCPU
	ev, rt, err := session.Lost()
	if err != nil {
		t.Fatalf("query lost: %v", err)
	}
	return registryMaskResult{delivered: n, eventsLost: ev, rtLost: rt, cpu: cpu}
}

func processCPU(t *testing.T) time.Duration {
	t.Helper()
	var c, e, k, u windows.Filetime
	if err := windows.GetProcessTimes(windows.CurrentProcess(), &c, &e, &k, &u); err != nil {
		t.Fatal(err)
	}
	ft := func(f windows.Filetime) time.Duration {
		return time.Duration(int64(f.HighDateTime)<<32|int64(f.LowDateTime)) * 100
	}
	return ft(k) + ft(u)
}
