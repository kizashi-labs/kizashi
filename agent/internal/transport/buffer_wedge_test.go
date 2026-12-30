package transport

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// **壊れた segment 1 つで退避全体が詰まらないこと。**
//
// Ack は head から順にしか消さず、送れなかったものは ack されません。
// つまり head の segment が 1 つ読めなくなると head が永久に進まず、
// **その端末は以後ずっと何も送らなくなります**。しかも ReadBatch は
// エラーを返さないので、外形上は「送るものが無い」と区別がつきません。
func TestOneCorruptSegmentDoesNotWedgeTheSpool(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{3}, 32)
	rb, err := NewEncryptedRingBuffer(dir, 8, key)
	if err != nil {
		t.Fatalf("作れません: %v", err)
	}
	rb.segTarget = 1 // 1 segment に 1 record（segment 単位の壊れ方を見る）
	for _, b := range [][]byte{[]byte("1番目"), []byte("2番目"), []byte("3番目")} {
		if err := rb.Write(b); err != nil {
			t.Fatalf("書けません: %v", err)
		}
	}

	// 先頭を壊す（書き込み中の電源欠損や、鍵の不一致で起きる形）。
	names, err := filepath.Glob(filepath.Join(dir, "*"))
	if err != nil || len(names) == 0 {
		t.Fatalf("segment が見つかりません: %v", err)
	}
	if err := os.WriteFile(names[0], []byte("壊れている"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 壊れた 1 つの後ろにある健全なデータが届くこと。
	var got [][]byte
	for round := 0; round < 5 && len(got) < 2; round++ {
		batch, err := rb.ReadBatch(10)
		if err != nil {
			t.Fatalf("予期しないエラー: %v", err)
		}
		got = append(got, batch...)
		rb.Ack(len(batch))
	}
	if len(got) != 2 {
		t.Fatalf("壊れた 1 つの後ろが届きません。退避が詰まっています: %q", got)
	}
	if rb.CorruptDropped() != 1 {
		t.Fatalf("捨てた件数が %d です。**黙って捨てると誰も気づけません**", rb.CorruptDropped())
	}
}

// 壊れているのが head でないとき、その手前までは返すこと。
//
// **跨いで捨てない**ための制約です。head が進んだ次の回に同じ判断が当たります。
func TestACorruptSegmentBehindHeadIsNotSkippedOver(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{3}, 32)
	rb, err := NewEncryptedRingBuffer(dir, 8, key)
	if err != nil {
		t.Fatal(err)
	}
	rb.segTarget = 1 // 1 segment に 1 record（segment 単位の壊れ方を見る）
	for _, b := range [][]byte{[]byte("A"), []byte("B"), []byte("C")} {
		if err := rb.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	names, _ := filepath.Glob(filepath.Join(dir, "*"))
	if len(names) < 3 {
		t.Fatalf("segment が %d 個しかありません", len(names))
	}
	// 2 番目を壊す。
	if err := os.WriteFile(names[1], []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	batch, err := rb.ReadBatch(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(batch) != 1 || !bytes.Equal(batch[0], []byte("A")) {
		t.Fatalf("head の手前までを返すべきです: %q", batch)
	}
	if rb.CorruptDropped() != 0 {
		t.Fatal("head でない segment を捨てました")
	}
}

// **壊れた segment でプロセスが死なないこと。**
//
// size はファイルの先頭 8 バイトそのもので、検証せずに
// `make([]byte, size)` していました。巨大な値が入ると
// `makeslice: len out of range` で **panic し、エージェントが死にます**。
// ディスクの破損でも、書き込み中の電源断でも起きます。
//
// 詰まるよりこちらが重いので、単独で留めます。
func TestAHugeLengthHeaderDoesNotCrashTheAgent(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{3}, 32)
	rb, err := NewEncryptedRingBuffer(dir, 8, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := rb.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	names, _ := filepath.Glob(filepath.Join(dir, "*"))
	if len(names) == 0 {
		t.Fatal("segment がありません")
	}
	// 長さ = 0xFFFFFFFFFFFFFFFF。以前はこれで落ちました。
	huge := bytes.Repeat([]byte{0xFF}, 8)
	if err := os.WriteFile(names[0], huge, 0o600); err != nil {
		t.Fatal(err)
	}
	// panic すればこのテストプロセスごと死ぬので、戻ってくること自体が判定。
	if _, err := rb.ReadBatch(1); err != nil {
		t.Fatalf("予期しないエラー: %v", err)
	}
	if rb.CorruptDropped() != 1 {
		t.Fatalf("捨てた件数が %d です", rb.CorruptDropped())
	}
}

// readSegment は `io.ReadFull` を使うこと。
//
// **これだけは振る舞いで留められません。** `os.File.Read` は要求より少なく
// 読んで nil を返してよいが、ローカルのファイルではほぼ起きないので、
// テストで再現できません（`f.Read` に戻す変異をかけても、上の 3 本は
// 緑のままでした）。
//
// しかし短く読めた payload は復号に失敗し、ReadBatch はそれを
// **「壊れている」と判定して捨てます**。つまりここを戻すと、
// 健全なテレメトリを落とす経路ができます。走査で留めます。
func TestReadSegmentUsesReadFull(t *testing.T) {
	src, err := os.ReadFile("buffer.go")
	if err != nil {
		t.Fatalf("buffer.go を読めません: %v", err)
	}
	text := string(src)
	i := strings.Index(text, "func (rb *RingBuffer) readSegment(")
	if i < 0 {
		t.Fatal("readSegment が見つかりません。**走査が空を掘んでいます**")
	}
	body := text[i:]
	if j := strings.Index(body, "\nfunc "); j > 0 {
		body = body[:j]
	}
	if strings.Contains(body, "f.Read(") {
		t.Fatal("readSegment が f.Read を使っています。短く読めた segment が " +
			"「壊れている」と判定され、**健全なテレメトリが捨てられます**")
	}
	if !strings.Contains(body, "io.ReadFull(f, payload)") {
		t.Fatal("readSegment が payload を io.ReadFull で読んでいません")
	}
}
