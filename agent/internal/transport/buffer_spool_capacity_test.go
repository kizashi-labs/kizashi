package transport

// ★この file は、直す前の buffer.go でも**そのままコンパイルできる**ように
// 書いてある（新しい欄や定数を使わない）。直す前のコードで赤になることを
// 確かめるため（PR の本文に結果がある）。

import (
	"bytes"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/edr-platform/agent/internal/telemetryloss"
)

func evictedSoFar() uint64 {
	return telemetryloss.Snapshot()[telemetryloss.SpoolEvictedBatches]
}

// smallBatch は、イベント 1 件のバッチを protojson にした大きさ（実測 470 バイト、
// 2026-12-15。ネットワークのイベント 1 件）に近い大きさの record を作る。
func smallBatch(i int) []byte {
	b := []byte(fmt.Sprintf(`{"agentId":"0b6f2c1e","sequenceId":"%d","events":[`, i))
	b = append(b, bytes.Repeat([]byte("x"), 420)...)
	return append(b, "]}"...)
}

// ★**繋がっていない間の少ないバッチが、容量を使い切る前に消えないこと**（2026-12-15）。
//
// 以前は 1 バッチ = 1 ファイルで、ファイルの数の上限 10,000 に届くと古い方から
// 消していた。繋がっていない間は 500ms ごとに 1 バッチできるので、**約 83 分で
// 消え始めていた**。そのとき使っている容量は 10,000 × 約 0.5 KB = 約 5 MB で、
// 容量の上限（既定 100 MB）の 5% しか使っていなかった。
//
// 12,000 バッチ（＝100 分ぶん、約 6 MB）を既定の設定で書いて、1 つも消えない
// ことを見る。直す前のコードでは 2,000 バッチが消える。
func TestSpoolKeepsSmallBatchesPastTheOldFileCountCap(t *testing.T) {
	dir := t.TempDir()
	rb, err := NewRingBuffer(dir, 100) // 既定の容量
	if err != nil {
		t.Fatal(err)
	}
	const n = 12000 // 500ms ごとに 1 つで 100 分
	before := evictedSoFar()
	for i := 0; i < n; i++ {
		if err := rb.Write(smallBatch(i)); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
	}
	if got := evictedSoFar() - before; got != 0 {
		t.Errorf("容量に余裕があるのに %d バッチを追い出しました（使用 %d バイト / 上限 %d）",
			got, rb.BytesUsed(), rb.maxBytes)
	}
	if rb.Len() != n {
		t.Errorf("Len = %d, want %d", rb.Len(), n)
	}
	// ファイルの数は容量に比例する（run1 の 71,446 本のような膨らみ方をしない）。
	// 約 6 MB なら、256 KiB の segment で 25 本前後。
	files, _ := filepath.Glob(filepath.Join(dir, "*.buf"))
	if len(files) > 40 {
		t.Errorf("ファイルが %d 本あります（%d バイトなら 40 本以下のはず）", len(files), rb.BytesUsed())
	}

	// 最も古いものから順に、全部読み戻せること。
	first, err := rb.ReadBatch(1)
	if err != nil || len(first) != 1 || !bytes.Equal(first[0], smallBatch(0)) {
		t.Fatalf("最も古いバッチが読めません: %v", err)
	}
	got := 0
	for {
		b, err := rb.ReadBatch(500)
		if err != nil {
			t.Fatal(err)
		}
		if len(b) == 0 {
			break
		}
		for j, rec := range b {
			if !bytes.Equal(rec, smallBatch(got+j)) {
				t.Fatalf("%d 番目が順番どおりではありません", got+j)
			}
		}
		got += len(b)
		rb.Ack(len(b))
	}
	if got != n || rb.Len() != 0 {
		t.Errorf("読み戻せたのは %d / %d、残り Len=%d", got, n, rb.Len())
	}
}

// ★**容量の上限に届いたら、古い方から消し、消したバッチの数を数えること。**
//
// segment には複数のバッチが入るので、数えるのは segment の数ではなく、その中で
// まだ送っていなかったバッチの数。書いた数 = 残っている数 + 数えた数 が合うこと、
// 残っているのが新しい方であることを見る。
func TestSpoolEvictsOldestAtTheByteCapAndCountsEveryBatch(t *testing.T) {
	rb, err := NewEncryptedRingBuffer(t.TempDir(), 1, bytes.Repeat([]byte{7}, 32)) // 1 MB
	if err != nil {
		t.Fatal(err)
	}
	const n = 4000 // 約 2 MB を 1 MB に
	before := evictedSoFar()
	for i := 0; i < n; i++ {
		if err := rb.Write(smallBatch(i)); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
		if used := rb.BytesUsed(); used > rb.maxBytes {
			t.Fatalf("write %d: 使用 %d バイトが上限 %d を超えました", i, used, rb.maxBytes)
		}
	}
	evicted := int(evictedSoFar() - before)
	kept := rb.Len()
	if evicted == 0 {
		t.Fatal("上限の 2 倍を書いたのに、追い出しを 1 つも数えていません")
	}
	if kept+evicted != n {
		t.Fatalf("残り %d + 数えた %d = %d、書いたのは %d。**数えずに消えた分があります**",
			kept, evicted, kept+evicted, n)
	}
	// 残っているのは新しい方の kept 個で、途切れていない。
	b, err := rb.ReadBatch(n)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != kept {
		t.Fatalf("読めたのは %d、Len は %d", len(b), kept)
	}
	if !bytes.Equal(b[0], smallBatch(evicted)) || !bytes.Equal(b[len(b)-1], smallBatch(n-1)) {
		t.Fatal("残っているのが「新しい方から途切れずに」ではありません")
	}
}
