//go:build windows

package windows

import (
	"fmt"
	"testing"
	"time"
)

// 満杯の棚へ入れたとき、押し出されるのは**入れた順で最古**の控えである。
// 以前の全走査と同じ答えを、走査せずに出せていることを固定する。
func TestShelfOrderEvictsTheOldestRecordedEntry(t *testing.T) {
	resetFileActor(t, []string{`C:\Users`})
	for i := 0; i < fileActorMax; i++ {
		recordFileActor(dosPathToNT(fmt.Sprintf(`C:\Users\fill\%d`, i)), uint32(i+1))
	}
	recordFileActor(dosPathToNT(`C:\Users\alice\newest.txt`), 9999)

	if got := fileActorEvicted.Load(); got != 1 {
		t.Fatalf("押し出しが %d 件です（1 のはず）", got)
	}
	if _, pid := takeFileActor(`C:\Users\fill\0`); pid != 0 {
		t.Errorf("最古（fill\\0）が残っています (pid=%d)", pid)
	}
	if _, pid := takeFileActor(`C:\Users\fill\1`); pid != 2 {
		t.Errorf("2 番目に古い控えまで消えています (pid=%d)", pid)
	}
	if _, pid := takeFileActor(`C:\Users\alice\newest.txt`); pid != 9999 {
		t.Errorf("新しい控えが入っていません (pid=%d)", pid)
	}
}

// 同じパスを控え直すと、その控えは**最後尾へ回る**。古い位置の列の項目は
// 死んでいるので、押し出しの対象にならない（遅延削除が効いている）。
func TestShelfOrderReRecordMovesTheEntryToTheBack(t *testing.T) {
	resetFileActor(t, []string{`C:\Users`})
	for i := 0; i < fileActorMax; i++ {
		recordFileActor(dosPathToNT(fmt.Sprintf(`C:\Users\fill\%d`, i)), uint32(i+1))
	}
	// 最古を控え直す。棚の件数は変わらない（上書き）。
	recordFileActor(dosPathToNT(`C:\Users\fill\0`), 7777)
	if got := fileActorEvicted.Load(); got != 0 {
		t.Fatalf("上書きで押し出しが %d 件起きています", got)
	}
	recordFileActor(dosPathToNT(`C:\Users\alice\newest.txt`), 9999)

	if _, pid := takeFileActor(`C:\Users\fill\0`); pid != 7777 {
		t.Errorf("控え直した fill\\0 が押し出されています (pid=%d)。"+
			"**古い位置の項目を生きていると読んでいる**", pid)
	}
	if _, pid := takeFileActor(`C:\Users\fill\1`); pid != 0 {
		t.Errorf("最古になった fill\\1 が残っています (pid=%d)", pid)
	}
}

// 引き当てで消えた控えは、列の先頭にあっても押し出しに数えない。
func TestShelfOrderSkipsEntriesTakenBeforeEviction(t *testing.T) {
	resetFileActor(t, []string{`C:\Users`})
	for i := 0; i < fileActorMax; i++ {
		recordFileActor(dosPathToNT(fmt.Sprintf(`C:\Users\fill\%d`, i)), uint32(i+1))
	}
	// 先頭 3 件を引き当てで消す → 棚は満杯ではなくなる。
	for i := 0; i < 3; i++ {
		takeFileActor(fmt.Sprintf(`C:\Users\fill\%d`, i))
	}
	for i := 0; i < 4; i++ {
		recordFileActor(dosPathToNT(fmt.Sprintf(`C:\Users\more\%d`, i)), 5000)
	}
	// 3 件ぶんは空きに入り、4 件目で 1 件だけ押し出す。押し出されるのは fill\3。
	if got := fileActorEvicted.Load(); got != 1 {
		t.Fatalf("押し出しが %d 件です（1 のはず）", got)
	}
	if _, pid := takeFileActor(`C:\Users\fill\3`); pid != 0 {
		t.Errorf("生きている最古（fill\\3）が残っています (pid=%d)", pid)
	}
	if _, pid := takeFileActor(`C:\Users\fill\4`); pid != 5 {
		t.Errorf("fill\\4 まで消えています (pid=%d)", pid)
	}
}

// 期限切れは**掃除**で消え、押し出しには数えない（以前の全走査と同じ会計）。
// 削除・名前変更の棚では掃除を fileOpTTLSwept に数える。
func TestShelfOrderSweepsExpiredOpsWithoutCountingEvictions(t *testing.T) {
	setupFileOps(t)
	savedTTL := fileActorTTL
	fileActorTTL = 20 * time.Millisecond
	t.Cleanup(func() { fileActorTTL = savedTTL })

	for i := 0; i < fileOpMax; i++ {
		recordFileOp(fileOpDelete, dosPathToNT(fmt.Sprintf(`C:\Users\old\%d`, i)), 10, false)
	}
	time.Sleep(3 * fileActorTTL)

	evicted, swept := fileOpEvicted.Load(), fileOpTTLSwept.Load()
	recordFileOp(fileOpDelete, dosPathToNT(`C:\Users\new.txt`), 11, false)

	if got := fileOpEvicted.Load() - evicted; got != 0 {
		t.Errorf("期限切れしか無いのに押し出しを %d 件数えています", got)
	}
	if got := fileOpTTLSwept.Load() - swept; got != uint64(fileOpMax) {
		t.Errorf("掃除が %d 件です（期限切れの %d 件すべてのはず）", got, fileOpMax)
	}
	fileOpMu.Lock()
	n := len(fileOps)
	fileOpMu.Unlock()
	if n != 1 {
		t.Errorf("掃除の後の棚が %d 件です（新しい 1 件のはず）", n)
	}
}

// 削除・名前変更の棚も、最古を走査せずに押し出す。
func TestShelfOrderEvictsTheOldestOp(t *testing.T) {
	setupFileOps(t)
	for i := 0; i < fileOpMax; i++ {
		recordFileOp(fileOpRename, dosPathToNT(fmt.Sprintf(`C:\Users\op\%d`, i)), uint32(i+1), false)
	}
	evicted := fileOpEvicted.Load()
	recordFileOp(fileOpRename, dosPathToNT(`C:\Users\op\new`), 9999, false)
	if got := fileOpEvicted.Load() - evicted; got != 1 {
		t.Fatalf("押し出しが %d 件です（1 のはず）", got)
	}
	fileOpMu.Lock()
	_, oldest := fileOps[fileOpKey{kind: fileOpRename, path: lookupKeyFor(`C:\Users\op\0`)}]
	_, second := fileOps[fileOpKey{kind: fileOpRename, path: lookupKeyFor(`C:\Users\op\1`)}]
	fileOpMu.Unlock()
	if oldest {
		t.Error("最古（op\\0）が残っています")
	}
	if !second {
		t.Error("2 番目に古い控え（op\\1）まで消えています")
	}
}

// 列は伸び続けない。満杯にならない棚で同じ鍵を控え直し続けても、死んだ項目は
// 詰め直しで捨てられる（遅延削除の代償が際限の無い記憶にならないこと）。
func TestShelfOrderQueueStaysBounded(t *testing.T) {
	resetFileActor(t, []string{`C:\Users`})
	p := dosPathToNT(`C:\Users\alice\same.txt`)
	for i := 0; i < 20*fileActorMax; i++ {
		recordFileActor(p, uint32(i+1))
	}
	fileActorMu.Lock()
	n := fileActorOrder.len()
	fileActorMu.Unlock()
	if limit := 2*fileActorMax + 64; n > limit {
		t.Errorf("列が %d 項目まで伸びています（上限 %d）", n, limit)
	}
}

// ★**満杯の棚への 1 件は、棚の大きさに比例しない。** これが本題である。
//
// 以前の実装は満杯のたびに棚を 2 回全走査し、手元で 1 件 約 535µs かかった
// （`BenchmarkRecordFileActorWhenFull`）。ETW Kernel-File のコールバックの
// 中で払う額なので、満杯のあいだ消費スレッドは毎秒 2,000 件弱しか捌けず、
// Inspector の 6 時間ごとの波で EventsLost が 47 万件出た（ENDPOINT-01、
// 2026-12-14）。いまは約 2.6µs。
//
// 閾値の 50µs は**新旧の間の 1 桁ずつ外側**に置いてある。遅い CI の
// ランナーで新しい実装が 10 倍遅くなっても通り、古い実装は 10 倍速く
// なっても落ちる。
func TestShelfOrderFullShelfRecordDoesNotScan(t *testing.T) {
	resetFileActor(t, []string{`C:\Users`})
	for i := 0; i < fileActorMax; i++ {
		recordFileActor(dosPathToNT(fmt.Sprintf(`C:\Users\fill\%d`, i)), uint32(i+1))
	}
	const n = 2000
	keys := make([]string, n)
	for i := range keys {
		keys[i] = dosPathToNT(fmt.Sprintf(`C:\Users\new\%d`, i))
	}
	start := time.Now()
	for _, k := range keys {
		recordFileActor(k, 7)
	}
	per := time.Since(start) / n
	if got := fileActorEvicted.Load(); got != n {
		t.Fatalf("押し出しが %d 件です（%d のはず。満杯のまま測れていない）", got, n)
	}
	if per > 50*time.Microsecond {
		t.Errorf("満杯の棚への 1 件が %v かかっています（50µs 以下のはず）。"+
			"**押し出しが棚を走査している** —— ETW のコールバックが詰まり、"+
			"カーネルがイベントを捨てる（shelf_order.go の注記）", per)
	}
}
