package resource

// Go の heap の内訳を、300 秒ごとの「エージェント自身の資源使用量」の行に載せる。
//
// ★なぜ要るのか（2026-12-15、ENDPOINT-01）。常時の RSS が、大きなバースト
// （Amazon Inspector・Defender のスキャン）の後で 55MB から約 100MB に上がり、
// 下がらないまま残った。1.4.59 でも 12-14 に同じ形が出ている（12 時間で
// 102〜120MB）。これが漏れなのか、Go のランタイムが空きを OS に返していない
// だけなのかは、**RSS からは答えが出ない**。agent は heap をどこにも出して
// いなかった（health の HTTP サーバはコードはあるが起動されていない）。
// だから端末を手ビルドに入れ替えずには測れなかった。
//
// 載せる数で、次の 3 つを分けられる:
//
//	heap_live_mb      直前の GC の後に生きていたもの。上がったまま → 何かが持っている
//	heap_free_mb      ランタイムが空きのまま持っていて、まだ OS に返していないもの
//	heap_released_mb  OS に返したもの（RSS には入らない）
//
// ★runtime.ReadMemStats ではなく runtime/metrics を使う。ReadMemStats は
// 世界を止める（throttle.go の currentUseMB の注記）。runtime/metrics の
// Read は止めない。
import "runtime/metrics"

// heapBreakdown is one reading of the Go heap, in bytes.
type heapBreakdown struct {
	Live     uint64 // /gc/heap/live:bytes
	Goal     uint64 // /gc/heap/goal:bytes
	Objects  uint64 // /memory/classes/heap/objects:bytes
	Unused   uint64 // /memory/classes/heap/unused:bytes
	Free     uint64 // /memory/classes/heap/free:bytes
	Released uint64 // /memory/classes/heap/released:bytes
	GoTotal  uint64 // /memory/classes/total:bytes
	Known    bool
}

var heapMetricNames = []string{
	"/gc/heap/live:bytes",
	"/gc/heap/goal:bytes",
	"/memory/classes/heap/objects:bytes",
	"/memory/classes/heap/unused:bytes",
	"/memory/classes/heap/free:bytes",
	"/memory/classes/heap/released:bytes",
	"/memory/classes/total:bytes",
}

// readHeapBreakdownFn is replaceable so the line's shape can be tested with
// known numbers.
var readHeapBreakdownFn = readHeapBreakdown

func readHeapBreakdown() heapBreakdown {
	samples := make([]metrics.Sample, len(heapMetricNames))
	for i, n := range heapMetricNames {
		samples[i].Name = n
	}
	metrics.Read(samples)
	vals := make([]uint64, len(samples))
	for i, s := range samples {
		// ★A metric this Go does not know comes back as KindBad. Then the
		// whole breakdown is reported as unknown rather than as zeros: a
		// zero heap_live_mb would read as "nothing is live".
		if s.Value.Kind() != metrics.KindUint64 {
			return heapBreakdown{}
		}
		vals[i] = s.Value.Uint64()
	}
	return heapBreakdown{
		Live: vals[0], Goal: vals[1], Objects: vals[2], Unused: vals[3],
		Free: vals[4], Released: vals[5], GoTotal: vals[6], Known: true,
	}
}

// heapAttrs returns the breakdown as log attributes, or nothing when it could
// not be read.
func heapAttrs(h heapBreakdown) []any {
	if !h.Known {
		return nil
	}
	const mb = 1024 * 1024
	f := func(b uint64) float64 { return round1(float64(b) / mb) }
	return []any{
		"heap_live_mb", f(h.Live),
		"heap_goal_mb", f(h.Goal),
		"heap_objects_mb", f(h.Objects),
		"heap_unused_mb", f(h.Unused),
		"heap_free_mb", f(h.Free),
		"heap_released_mb", f(h.Released),
		"go_total_mb", f(h.GoTotal),
	}
}
