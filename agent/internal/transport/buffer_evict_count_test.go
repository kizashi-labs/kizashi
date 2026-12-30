package transport

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// ファイルの数の上限（歯止め）で消したときも数えること（1 segment に 1 バッチの形）。
func TestRingBufferCountsEvictedSegments(t *testing.T) {
	rb, err := NewRingBuffer(t.TempDir(), 100)
	if err != nil {
		t.Fatal(err)
	}
	rb.maxFiles = 3
	rb.segTarget = 1 // 1 segment に 1 バッチ

	before := evictedSoFar()
	for i := 0; i < 5; i++ {
		if err := rb.Write([]byte("segment")); err != nil {
			t.Fatal(err)
		}
	}
	if got := evictedSoFar() - before; got != 2 {
		t.Errorf("追い出しの数え = %d, want 2（5 本書いて上限 3 本）", got)
	}
}

// 再起動の後も、追記された segment の中のバッチを全部数えて読めること。
// 再起動の前のファイルには追記しない（途中で切れているかもしれないため）。
func TestSpoolRecoversAppendedSegmentsAndDoesNotAppendToThem(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{9}, 32)
	rb, err := NewEncryptedRingBuffer(dir, 8, key)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		if err := rb.Write(smallBatch(i)); err != nil {
			t.Fatal(err)
		}
	}
	used := rb.BytesUsed()

	again, err := NewEncryptedRingBuffer(dir, 8, key)
	if err != nil {
		t.Fatal(err)
	}
	if again.Len() != 10 || again.BytesUsed() != used {
		t.Fatalf("再起動後 Len=%d used=%d, want 10 / %d", again.Len(), again.BytesUsed(), used)
	}
	if err := again.Write(smallBatch(10)); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.buf"))
	if len(files) != 2 {
		t.Fatalf("ファイルが %d 本。再起動前の segment に追記しています", len(files))
	}
	b, err := again.ReadBatch(100)
	if err != nil || len(b) != 11 {
		t.Fatalf("読めたのは %d 件: %v", len(b), err)
	}
	for i, rec := range b {
		if !bytes.Equal(rec, smallBatch(i)) {
			t.Fatalf("%d 番目が違います", i)
		}
	}
}

// segment の途中まで ack したら、残りから読めること。**再起動の後も**
// （送り済みの分を重ねて送らない。サーバは重複を除いていない）。
func TestSpoolPartialAckInsideASegment(t *testing.T) {
	dir := t.TempDir()
	rb, err := NewRingBuffer(dir, 8)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		_ = rb.Write(smallBatch(i))
	}
	b, _ := rb.ReadBatch(3)
	rb.Ack(len(b))
	if rb.Len() != 7 {
		t.Fatalf("Len=%d, want 7", rb.Len())
	}
	rb, err = NewRingBuffer(dir, 8) // 再起動
	if err != nil {
		t.Fatal(err)
	}
	if rb.Len() != 7 {
		t.Fatalf("再起動後 Len=%d, want 7（ack 済みの位置を忘れています）", rb.Len())
	}
	b, _ = rb.ReadBatch(100)
	if len(b) != 7 || !bytes.Equal(b[0], smallBatch(3)) {
		t.Fatalf("ack した後ろから読めていません（%d 件）", len(b))
	}
	rb.Ack(7)
	if rb.Len() != 0 || rb.BytesUsed() != 0 {
		t.Fatalf("全部 ack した後 Len=%d used=%d", rb.Len(), rb.BytesUsed())
	}
}

// segment の末尾が途中で切れていたら（書き込み中の電源断）、手前の record は
// 届け、切れた残りは数えて捨てること。
func TestSpoolTornTailKeepsTheRecordsBeforeIt(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{5}, 32)
	rb, err := NewEncryptedRingBuffer(dir, 8, key)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		_ = rb.Write(smallBatch(i))
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.buf"))
	if len(files) != 1 {
		t.Fatalf("segment が %d 本", len(files))
	}
	f, err := os.OpenFile(files[0], os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write([]byte{200, 0, 0, 0, 0, 0, 0, 0, 'x', 'y'}) // 長さ 200 で本体 2 バイト
	_ = f.Close()

	again, err := NewEncryptedRingBuffer(dir, 8, key)
	if err != nil {
		t.Fatal(err)
	}
	b, err := again.ReadBatch(10)
	if err != nil || len(b) != 3 {
		t.Fatalf("切れた手前の 3 件が読めません（%d 件）: %v", len(b), err)
	}
	again.Ack(3)
	if again.Len() != 0 {
		t.Fatalf("Len=%d", again.Len())
	}
	if again.CorruptDropped() != 1 {
		t.Fatalf("切れた残りを数えていません（%d）", again.CorruptDropped())
	}
}

// segment の中の 1 record が読めなくても、その前は届け、それを跨いで捨てず、
// 先頭になったら捨てて後ろを届けること。
func TestSpoolCorruptRecordInsideASegment(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{6}, 32)
	rb, err := NewEncryptedRingBuffer(dir, 8, key)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		_ = rb.Write(smallBatch(i))
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.buf"))
	raw, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	// 2 番目の record の本体の 1 バイトを変える（長さはそのまま＝GCM で落ちる）。
	first := 8 + int(uint64(raw[0])|uint64(raw[1])<<8|uint64(raw[2])<<16)
	raw[first+8+20] ^= 0xFF
	if err := os.WriteFile(files[0], raw, 0o600); err != nil {
		t.Fatal(err)
	}

	b, _ := rb.ReadBatch(10)
	if len(b) != 1 || !bytes.Equal(b[0], smallBatch(0)) {
		t.Fatalf("壊れた record の手前だけを返すべきです（%d 件）", len(b))
	}
	if rb.CorruptDropped() != 0 {
		t.Fatal("先頭でない record を捨てました")
	}
	rb.Ack(1)
	b, _ = rb.ReadBatch(10)
	if len(b) != 1 || !bytes.Equal(b[0], smallBatch(2)) {
		t.Fatalf("壊れた record の後ろが届きません（%d 件）", len(b))
	}
	if rb.CorruptDropped() != 1 || rb.Len() != 1 {
		t.Fatalf("CorruptDropped=%d Len=%d, want 1 / 1", rb.CorruptDropped(), rb.Len())
	}
}

// ★**起動時に件数を数えられなかった segment を、0 件として扱わないこと**
// （Codex の指摘、#2491）。
//
// 0 件として覚えると、ReadBatch はそれを飛ばして次の segment を返し、その分を
// Ack したときに飛ばした segment を**送らずにも数えずにも**消す。数えられない
// 間は止まり、読めるようになったら最も古いものから順に返すこと。
func TestSpoolSegmentUncountableAtStartupIsNotTreatedAsEmpty(t *testing.T) {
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

	broken := true
	orig := countSegment
	countSegment = func(path string) (int, bool, error) {
		if broken && path == firstSeg {
			return 0, false, errors.New("一時的に開けない")
		}
		return orig(path)
	}
	t.Cleanup(func() { countSegment = orig })

	again, err := NewRingBuffer(dir, 8) // 再起動。最初の segment だけ数えられない
	if err != nil {
		t.Fatal(err)
	}
	if again.Len() < 2 {
		t.Fatalf("Len=%d。数えられない segment を 0 件と読んでいます", again.Len())
	}
	b, err := again.ReadBatch(10)
	if err == nil {
		t.Fatal("数えられない先頭で空と nil を返しました（呼び手は「送るものが無い」と読みます）")
	}
	if len(b) != 0 {
		t.Fatalf("数えられない segment を飛ばして %d 件返しました（Ack すると飛ばした分が消えます）", len(b))
	}

	broken = false // 読めるようになった
	if again.Len() != 2 {
		t.Fatalf("読めるようになった後 Len=%d, want 2", again.Len())
	}
	b, err = again.ReadBatch(10)
	if err != nil || len(b) != 2 || !bytes.Equal(b[0], smallBatch(0)) || !bytes.Equal(b[1], smallBatch(1)) {
		t.Fatalf("最も古いものから順に返していません（%d 件）: %v", len(b), err)
	}
	again.Ack(2)
	if again.Len() != 0 || again.CorruptDropped() != 0 {
		t.Fatalf("Len=%d CorruptDropped=%d", again.Len(), again.CorruptDropped())
	}
}
