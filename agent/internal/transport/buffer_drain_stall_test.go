package transport

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/edr-platform/agent/internal/telemetryloss"
)

// ★**読めない segment の手前で、ReadBatch が「空」と「読めない」を区別せずに
// 返さないこと**（技術見直し 2026-12-18 の B12）。
//
// 以前は、先頭の segment が一時的に読めない（件数を数えられない・開けない）と
// ReadBatch は空の列と nil を返していた。drainBuffer はそれを「送るものが無い」
// と読んで戻るので、**次に繋がり直すまで吐き出しが止まり、ログにも何も出ない**。
// しかもその segment がずっと読めないままなら、繋がり直しても毎回同じ所で止まる。
func TestSpoolReadBatchReportsAnUnreadableHead(t *testing.T) {
	dir := t.TempDir()
	rb, err := NewRingBuffer(dir, 8)
	if err != nil {
		t.Fatal(err)
	}
	rb.segTarget = 1 // 1 segment に 1 バッチ
	for i := 0; i < 2; i++ {
		if err := rb.Write(smallBatch(i)); err != nil {
			t.Fatal(err)
		}
	}
	firstSeg := rb.segmentPath(0)

	orig := countSegment
	countSegment = func(path string) (int, bool, error) {
		if path == firstSeg {
			return 0, false, errors.New("開けない（試験）")
		}
		return orig(path)
	}
	t.Cleanup(func() { countSegment = orig })

	again, err := NewRingBuffer(dir, 8)
	if err != nil {
		t.Fatal(err)
	}
	b, err := again.ReadBatch(10)
	if len(b) != 0 {
		t.Fatalf("読めない segment を飛ばして %d 件返しました", len(b))
	}
	if err == nil {
		t.Fatalf("Len=%d なのに ReadBatch が空と nil を返しました。"+
			"呼び手は「送るものが無い」と読んで吐き出しを止めます", again.Len())
	}
}

func unreadableSoFar() uint64 {
	return telemetryloss.Snapshot()[telemetryloss.SpoolUnreadableBatches]
}

// 同じ segment が読めないまま続いたら、脇へ退けて（数えて）先へ進むこと。
// 一瞬の失敗では退けないこと。
//
// 以前は、読めない segment がずっと読めないままだと、その後ろは**永久に**
// 送られなかった（繋がり直しても毎回同じ所で止まる）。
func TestSpoolSetsAsideAHeadThatStaysUnreadable(t *testing.T) {
	dir := t.TempDir()
	rb, err := NewRingBuffer(dir, 8)
	if err != nil {
		t.Fatal(err)
	}
	rb.segTarget = 1 // 1 segment に 1 バッチ
	for i := 0; i < 3; i++ {
		if err := rb.Write(smallBatch(i)); err != nil {
			t.Fatal(err)
		}
	}
	firstSeg := rb.segmentPath(0)

	broken := true
	orig := openSegment
	openSegment = func(path string) (*os.File, error) {
		if broken && path == firstSeg {
			return nil, errors.New("ロックされている（試験）")
		}
		return orig(path)
	}
	t.Cleanup(func() { openSegment = orig })

	clock := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	rb.now = func() time.Time { return clock }
	before := unreadableSoFar()

	// 一時的な失敗: 回数は足りても、時間が足りなければ退けない。
	for i := 0; i < unreadableAfterFailures+2; i++ {
		if b, err := rb.ReadBatch(10); err == nil || len(b) != 0 {
			t.Fatalf("%d 回目: 読めない先頭で %d 件・err=%v", i+1, len(b), err)
		}
	}
	// 読めるようになったら、何も失わずに最も古いものから返す。
	broken = false
	b, err := rb.ReadBatch(10)
	if err != nil || len(b) != 3 || !bytes.Equal(b[0], smallBatch(0)) {
		t.Fatalf("読めるようになった後 %d 件・err=%v（一時的な失敗で捨てています）", len(b), err)
	}
	if got := unreadableSoFar() - before; got != 0 || rb.CorruptDropped() != 0 {
		t.Fatalf("一時的な失敗を欠落に数えました: %d", got)
	}

	// 読めないまま続く: 回数と時間の両方を満たしたら退けて先へ進む。
	broken = true
	var last error
	for i := 0; i < unreadableAfterFailures; i++ {
		b, last = rb.ReadBatch(10)
		if i < unreadableAfterFailures-1 && (last == nil || len(b) != 0) {
			t.Fatalf("%d 回目で退けました（早すぎる）: %d 件", i+1, len(b))
		}
		clock = clock.Add(unreadableAfter / time.Duration(unreadableAfterFailures-1))
	}
	if last != nil || len(b) != 2 || !bytes.Equal(b[0], smallBatch(1)) || !bytes.Equal(b[1], smallBatch(2)) {
		t.Fatalf("読めない先頭の後ろが出てきません: %d 件・err=%v", len(b), last)
	}
	if got := unreadableSoFar() - before; got != 1 {
		t.Errorf("spool_unreadable_batches の増え = %d, want 1", got)
	}
	if rb.CorruptDropped() != 1 {
		t.Errorf("CorruptDropped = %d, want 1", rb.CorruptDropped())
	}
	if _, err := os.Stat(firstSeg + unreadableSuffix); err != nil {
		t.Errorf("脇へ退けたファイルがありません（消さずに名前を変えるはず）: %v", err)
	}
	rb.Ack(2)
	if rb.Len() != 0 {
		t.Fatalf("Len=%d, want 0", rb.Len())
	}

	// 再起動しても、脇へ退けたものは拾い直さない。
	again, err := NewRingBuffer(dir, 8)
	if err != nil {
		t.Fatal(err)
	}
	if again.Len() != 0 {
		t.Fatalf("再起動後 Len=%d。脇へ退けた segment を拾い直しています", again.Len())
	}
}

// 壊れた record を捨てたときも、サーバへ送る欠落の計数に載ること。
// 以前は CorruptDropped（どこからも読まれない）にしか数えていなかった。
func TestSpoolCorruptRecordsReachTheLossCounter(t *testing.T) {
	dir := t.TempDir()
	rb, err := NewEncryptedRingBuffer(dir, 8, bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if err := rb.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	other, err := NewEncryptedRingBuffer(dir, 8, bytes.Repeat([]byte{2}, 32)) // 鍵が合わない＝読めない
	if err != nil {
		t.Fatal(err)
	}
	before := unreadableSoFar()
	if b, err := other.ReadBatch(1); err != nil || len(b) != 0 {
		t.Fatalf("%d 件・err=%v", len(b), err)
	}
	if got := unreadableSoFar() - before; got != 1 {
		t.Errorf("spool_unreadable_batches の増え = %d, want 1", got)
	}
}

// 0 バイトの segment が先頭にあっても、その後ろの壊れた record を捨てたときに
// 数えが狂わないこと。
//
// 先頭の空の segment を退役させずに次の segment へ進むと、壊れた record を
// 捨てる判断が rb.head（＝空の segment）に当たり、**1 件を 2 件と数え**、
// 未送信の数（pending）も 1 つずれる。
func TestSpoolEmptyHeadSegmentIsRetiredBeforeDropping(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{1}, 32)
	if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%020d.buf", 0)), nil, 0600); err != nil {
		t.Fatal(err)
	}
	// 1 本目（seq 1）: 別の鍵で書く＝読めない record
	wrong, err := NewEncryptedRingBuffer(dir, 8, bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if err := wrong.Write([]byte("unreadable")); err != nil {
		t.Fatal(err)
	}
	// 2 本目（seq 2）: 正しい鍵で書く
	rb, err := NewEncryptedRingBuffer(dir, 8, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := rb.Write(smallBatch(0)); err != nil {
		t.Fatal(err)
	}
	b, err := rb.ReadBatch(10)
	if err != nil || len(b) != 1 || !bytes.Equal(b[0], smallBatch(0)) {
		t.Fatalf("%d 件・err=%v", len(b), err)
	}
	if rb.CorruptDropped() != 1 {
		t.Errorf("CorruptDropped = %d, want 1（空の segment の分まで捨てたと数えています）", rb.CorruptDropped())
	}
	rb.Ack(1)
	if rb.Len() != 0 {
		t.Fatalf("Len=%d, want 0", rb.Len())
	}
}

// setAsideUnreadableHead は、先頭の segment を読めないままにして、脇へ退ける
// ところまで ReadBatch を回す（試験用）。
func setAsideUnreadableHead(t *testing.T, rb *RingBuffer) {
	t.Helper()
	head := rb.segmentPath(rb.head)
	orig := openSegment
	openSegment = func(path string) (*os.File, error) {
		if path == head {
			return nil, errors.New("ロックされている（試験）")
		}
		return orig(path)
	}
	defer func() { openSegment = orig }()
	clock := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	rb.now = func() time.Time { return clock }
	for i := 0; i < unreadableAfterFailures; i++ {
		if _, err := rb.ReadBatch(10); err == nil {
			return // 退けて先へ進んだ
		}
		clock = clock.Add(unreadableAfter)
	}
	t.Fatal("退けませんでした")
}

// ★**名前を変えられなかったときに、元の .buf を消さないこと**（Codex の指摘、
// #2549）。消すと、回復できたはずのデータを「退けた」と言いながら失う。
func TestSpoolSetAsideKeepsTheSegmentWhenTheRenameFails(t *testing.T) {
	dir := t.TempDir()
	rb, err := NewRingBuffer(dir, 8)
	if err != nil {
		t.Fatal(err)
	}
	rb.segTarget = 1
	for i := 0; i < 2; i++ {
		if err := rb.Write(smallBatch(i)); err != nil {
			t.Fatal(err)
		}
	}
	first := rb.segmentPath(0)
	origRename := renameSegment
	renameSegment = func(string, string) error { return errors.New("名前を変えられない（試験）") }
	t.Cleanup(func() { renameSegment = origRename })

	setAsideUnreadableHead(t, rb)

	if _, err := os.Stat(first); err != nil {
		t.Fatalf("名前を変えられなかった segment を消しました: %v", err)
	}
	renameSegment = origRename
	// 再起動すれば、残った .buf をもう一度試す（読めれば送れる）。
	again, err := NewRingBuffer(dir, 8)
	if err != nil {
		t.Fatal(err)
	}
	b, err := again.ReadBatch(10)
	if err != nil || len(b) != 2 || !bytes.Equal(b[0], smallBatch(0)) {
		t.Fatalf("再起動後 %d 件・err=%v", len(b), err)
	}
}

// ★**退けた segment を、吐き切った後のディレクトリの作り直しで消さないこと**
// （Codex の指摘、#2549）。shrinkIfDrained は os.RemoveAll(rb.dir) でディレクトリ
// ごと消すので、.unreadable も一緒に消える。
func TestSpoolShrinkKeepsSetAsideSegments(t *testing.T) {
	dir := t.TempDir()
	rb, err := NewRingBuffer(dir, 8)
	if err != nil {
		t.Fatal(err)
	}
	rb.segTarget = 1
	rb.shrinkAt = 1 // 吐き切ったら作り直す
	for i := 0; i < 2; i++ {
		if err := rb.Write(smallBatch(i)); err != nil {
			t.Fatal(err)
		}
	}
	first := rb.segmentPath(0)

	setAsideUnreadableHead(t, rb)
	rb.Ack(1) // 残りを吐き切る → shrinkIfDrained

	if rb.Len() != 0 {
		t.Fatalf("Len=%d, want 0", rb.Len())
	}
	if _, err := os.Stat(first + unreadableSuffix); err != nil {
		t.Fatalf("退けた segment が消えています: %v", err)
	}
	// 作り直さなくても、その後の書き込みと読み出しは普通に動く。
	if err := rb.Write(smallBatch(9)); err != nil {
		t.Fatal(err)
	}
	b, err := rb.ReadBatch(10)
	if err != nil || len(b) != 1 || !bytes.Equal(b[0], smallBatch(9)) {
		t.Fatalf("%d 件・err=%v", len(b), err)
	}
}

// ★**脇へ退けたファイルを、後から退けたもので上書きしないこと**（Codex の
// 指摘、#2549）。吐き切った後に再起動すると、recover は .unreadable を拾わず
// seq を 0 から振り直すので、次に退ける segment が前と同じ名前になる。
// os.Rename は行き先があれば置き換える（Linux も Windows も）。
func TestSpoolSetAsideDoesNotOverwriteAnEarlierOne(t *testing.T) {
	dir := t.TempDir()
	for cycle := 0; cycle < 2; cycle++ {
		rb, err := NewRingBuffer(dir, 8) // 2 回目は再起動
		if err != nil {
			t.Fatal(err)
		}
		rb.segTarget = 1
		if err := rb.Write(smallBatch(cycle)); err != nil {
			t.Fatal(err)
		}
		setAsideUnreadableHead(t, rb)
		if rb.Len() != 0 {
			t.Fatalf("cycle %d: Len=%d", cycle, rb.Len())
		}
	}
	got, _ := filepath.Glob(filepath.Join(dir, "*"+unreadableSuffix))
	if len(got) != 2 {
		t.Fatalf("退けたファイルが %d 本（want 2）。前に退けたものを上書きしています: %v", len(got), got)
	}
	seen := map[string]bool{}
	for _, p := range got {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		seen[string(b[recordHeader:])] = true
	}
	if !seen[string(smallBatch(0))] || !seen[string(smallBatch(1))] {
		t.Fatal("退けたファイルの中身が揃っていません")
	}
}
