// Package killattr remembers which process terminated which, so that the
// component that notices a death can name the killer.
//
// # なぜ要るのか
//
// 2026-09-24、WIN-ENDPOINT-01 でウォッチドッグが約 6 秒周期で外から殺されては
// 起き直す嵐を観測した。watchdog.log には終了の記録が一切無く（TerminateProcess
// は後始末の機会を与えない）、SCM は 7031「予期せず終了」としか言わない。
// **誰が殺したかは、どこにも残っていなかった。** 候補（サーバの自動対応・
// 別の製品・検証作業）を切るのに、実行時の記録が 1 行あれば足りた。
//
// 殺された側は自分の死を記録できない。だから殺す呼び出しそのものを観測する
// 側（Windows では Kernel-Audit-API-Calls の ETW）がここへ書き、死に気づく側
// （wdrevive）がここから読む。
//
// # 何を保証しないか
//
// 記録は観測できたときだけ入る。センサが無効・未対応・取りこぼしなら
// Lookup は false を返す。**false は「誰も殺していない」ではない。**
package killattr

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// Killer is the process that terminated a target.
type Killer struct {
	PID uint32
	// Image is the killer's executable path, or "" when it could not be
	// resolved (a short-lived killer such as taskkill.exe may be gone by the
	// time the event is delivered).
	Image string
	At    time.Time
}

const (
	// maxEntries bounds memory. 記録は PID 単位で、系全体のプロセス終了を
	// 受けるので上限を置く。死に気づく側は数秒以内に読むので、古いものから
	// 捨ててよい。
	maxEntries = 256
	// ttl drops records nobody asked about.
	ttl = 5 * time.Minute
)

var (
	mu      sync.Mutex
	entries = map[uint32]Killer{}

	active atomic.Bool
)

// SetActive marks whether a sensor is feeding records. Await only waits when
// one is — otherwise there is nothing to wait for.
func SetActive(on bool) { active.Store(on) }

// Active reports whether a sensor is feeding records.
func Active() bool { return active.Load() }

// Record notes that k terminated target.
func Record(target uint32, k Killer) {
	if target == 0 {
		return
	}
	if k.At.IsZero() {
		k.At = time.Now()
	}
	mu.Lock()
	defer mu.Unlock()
	pruneLocked(time.Now())
	if len(entries) >= maxEntries {
		evictOldestLocked()
	}
	entries[target] = k
}

// Lookup returns who terminated target, if that was observed.
func Lookup(target uint32) (Killer, bool) {
	mu.Lock()
	defer mu.Unlock()
	k, ok := entries[target]
	return k, ok
}

// Await waits up to within for a record about target to arrive.
//
// ETW のリアルタイム配送はバッファ単位で、既定では最大 1 秒ほど遅れる。
// 死を待機ハンドルで知る側（wdrevive）はそれより速いので、少しだけ待つ。
// センサが動いていなければ待たない。
func Await(ctx context.Context, target uint32, within time.Duration) (Killer, bool) {
	if k, ok := Lookup(target); ok || !Active() {
		return k, ok
	}
	deadline := time.NewTimer(within)
	defer deadline.Stop()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return Killer{}, false
		case <-deadline.C:
			return Lookup(target)
		case <-tick.C:
			if k, ok := Lookup(target); ok {
				return k, true
			}
		}
	}
}

func pruneLocked(now time.Time) {
	for pid, k := range entries {
		if now.Sub(k.At) > ttl {
			delete(entries, pid)
		}
	}
}

func evictOldestLocked() {
	var oldest uint32
	var at time.Time
	for pid, k := range entries {
		if at.IsZero() || k.At.Before(at) {
			oldest, at = pid, k.At
		}
	}
	delete(entries, oldest)
}

// reset clears all state. Tests only.
func reset() {
	mu.Lock()
	entries = map[uint32]Killer{}
	mu.Unlock()
	active.Store(false)
}
