package transport

import (
	"bytes"
	"crypto/sha256"
	"testing"
)

// **鍵を入れ替えても、既にディスクにある退避データが読めること。**
//
// 退避バッファの鍵は agent ID から導出していました（公開情報から再現できる）。
// 乱数へ移しますが、**新しい鍵だけを渡すと、更新した瞬間に未送信のテレメトリが
// 全部読めなくなります** —— 更新のたびに静かに消える、いちばん気づきにくい形です。
func TestSegmentsWrittenWithTheOldKeyStillRead(t *testing.T) {
	dir := t.TempDir()
	old := sha256.Sum256([]byte("edr-agent-buffer-key-v1:agent-1"))
	fresh := bytes.Repeat([]byte{7}, 32)

	// 旧世代のエージェントが書いた状態を作る。
	before, err := NewEncryptedRingBuffer(dir, 8, old[:])
	if err != nil {
		t.Fatalf("旧世代のバッファを作れません: %v", err)
	}
	want := []byte("未送信のイベント")
	if err := before.Write(want); err != nil {
		t.Fatalf("書けません: %v", err)
	}

	// 更新後。新しい鍵で開き、古い鍵は復号の後退先として渡す。
	after, err := NewEncryptedRingBufferWithLegacy(dir, 8, fresh, old[:])
	if err != nil {
		t.Fatalf("新世代のバッファを作れません: %v", err)
	}
	got, err := after.ReadBatch(1)
	if err != nil {
		t.Fatalf("旧世代の segment を読めません: %v", err)
	}
	if len(got) != 1 || !bytes.Equal(got[0], want) {
		t.Fatalf("中身が違います: %q", got)
	}
}

// 後退先を渡さなければ読めないこと。
//
// 上のテストだけだと、**そもそも暗号化されていなくても緑**になります。
// 「後退先があるから読めた」ことを、無いと読めないことで確かめます。
func TestWithoutTheLegacyKeyTheOldSegmentIsUnreadable(t *testing.T) {
	dir := t.TempDir()
	old := sha256.Sum256([]byte("edr-agent-buffer-key-v1:agent-1"))
	fresh := bytes.Repeat([]byte{7}, 32)

	before, err := NewEncryptedRingBuffer(dir, 8, old[:])
	if err != nil {
		t.Fatalf("作れません: %v", err)
	}
	if err := before.Write([]byte("x")); err != nil {
		t.Fatalf("書けません: %v", err)
	}

	after, err := NewEncryptedRingBuffer(dir, 8, fresh)
	if err != nil {
		t.Fatalf("作れません: %v", err)
	}
	// **ReadBatch は読めない segment で break し、エラーを返しません。**
	// つまり後退先が無いと、更新後は空が返り続け、退避が永久に詰まって
	// **何も送られなくなります**——しかも無言で。ここで見るのはその形です。
	got, err := after.ReadBatch(1)
	if err != nil {
		t.Fatalf("予期しないエラー: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("後退先無しで旧世代の segment が読めました: %q。暗号化が効いていません", got)
	}
}

// 新しく書いたものは、古い鍵では読めないこと。
//
// **書く側が古い鍵のままだと、移行したつもりで何も変わっていません。**
func TestNewWritesAreNotReadableWithTheDerivedKey(t *testing.T) {
	dir := t.TempDir()
	old := sha256.Sum256([]byte("edr-agent-buffer-key-v1:agent-1"))
	fresh := bytes.Repeat([]byte{7}, 32)

	rb, err := NewEncryptedRingBufferWithLegacy(dir, 8, fresh, old[:])
	if err != nil {
		t.Fatalf("作れません: %v", err)
	}
	if err := rb.Write([]byte("新しいイベント")); err != nil {
		t.Fatalf("書けません: %v", err)
	}

	// 導出鍵だけを持つ読み手（＝端末 ID を知っているだけの相手）。
	attacker, err := NewEncryptedRingBuffer(dir, 8, old[:])
	if err != nil {
		t.Fatalf("作れません: %v", err)
	}
	got, err := attacker.ReadBatch(1)
	if err != nil {
		t.Fatalf("予期しないエラー: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("agent ID から導出した鍵で新しい segment が読めました: %q", got)
	}
}
