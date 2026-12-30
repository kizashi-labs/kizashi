//go:build windows

package windows

import (
	"fmt"
	"testing"
)

// BenchmarkRecordFileActorWhenFull は棚が満杯のときの 1 件の値段。
// ETW の Kernel-File のコールバック（消費スレッド）の中で払う額である。
// 全走査していた実装では 1 件 約 535µs、列で最古を引く今の実装では
// 約 2.6µs（2026-12-14、開発 PC。shelf_order.go の注記）。
func BenchmarkRecordFileActorWhenFull(b *testing.B) {
	resetFileActorB(b)
	for i := 0; i < fileActorMax; i++ {
		recordFileActor(dosPathToNT(fmt.Sprintf(`C:\Users\fill\%d`, i)), uint32(i+1))
	}
	keys := make([]string, 4096)
	for i := range keys {
		keys[i] = dosPathToNT(fmt.Sprintf(`C:\Users\new\%d`, i))
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		recordFileActor(keys[i%len(keys)]+fmt.Sprint(i/len(keys)), 7)
	}
}

// BenchmarkRecordFileActorOutsideRoots は監視ルート外（捨てる側）の値段。
func BenchmarkRecordFileActorOutsideRoots(b *testing.B) {
	resetFileActorB(b)
	p := dosPathToNT(`C:\Windows\Temp\x.tmp`)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		recordFileActor(p, 7)
	}
}

func resetFileActorB(b *testing.B) {
	b.Helper()
	fileActorMu.Lock()
	fileActors = make(map[string]fileActorEntry, 256)
	fileActorRoots = nil
	fileActorMu.Unlock()
	setFileActorRoots([]string{`C:\Users`})
	fileActorDisabled.Store(false)
}
