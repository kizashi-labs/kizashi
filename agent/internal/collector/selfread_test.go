package collector

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// 自分の読み取りが、読んでいる間と読み終えた直後は記録されていること。
//
// **これが無いと、エージェントは自分のハッシュ計算を「機微ファイルの
// 不審な読み取り」として報告します**（Linux の IN_ACCESS 監視が拾うため）。
func TestSelfReadIsRemembered(t *testing.T) {
	const p = "/etc/shadow-selfread-probe"
	if WasSelfRead(p) {
		t.Fatal("読んでいないのに記録があります")
	}
	done := MarkSelfRead(p)
	if !WasSelfRead(p) {
		t.Error("読んでいる最中なのに記録がありません")
	}
	done()
	if !WasSelfRead(p) {
		t.Error("読み終えた直後なのに記録がありません（inotify の配送は読み終えた後に届くことがある）")
	}
}

// 記録は「読み終えてから」数えて期限切れになること。**読み始めから数えると、
// 長い猶予を取らざるを得ず、他者の読み取りまで飲み込みます。**
func TestSelfReadExpiresAfterTheReadEnds(t *testing.T) {
	const p = "/etc/shadow-selfread-expiry"
	MarkSelfRead(p)()
	selfReadMu.Lock()
	selfReads[filepath.Clean(p)].lastEnd = time.Now().Add(-selfReadGrace - time.Second)
	selfReadMu.Unlock()
	if WasSelfRead(p) {
		t.Error("猶予を過ぎた記録が有効なままです（他者の読み取りを飲み込みます）")
	}
	// 期限切れは読んだ時点で捨てる（常駐しても増え続けないこと）。
	selfReadMu.Lock()
	_, ok := selfReads[filepath.Clean(p)]
	selfReadMu.Unlock()
	if ok {
		t.Error("期限切れの記録が残っています")
	}
}

// 同じファイルを並行して読むとき、片方が終わっても、もう片方が読んでいる
// 間は自分の読み取りのままであること。
func TestSelfReadCountsConcurrentReads(t *testing.T) {
	const p = "/etc/shadow-selfread-concurrent"
	a := MarkSelfRead(p)
	b := MarkSelfRead(p)
	a()
	selfReadMu.Lock()
	selfReads[filepath.Clean(p)].lastEnd = time.Now().Add(-time.Hour)
	selfReadMu.Unlock()
	if !WasSelfRead(p) {
		t.Error("もう一方がまだ読んでいるのに、記録が消えています")
	}
	b()
	b() // 2 回呼んでも数がずれないこと
	selfReadMu.Lock()
	n := selfReads[filepath.Clean(p)].inflight
	selfReadMu.Unlock()
	if n != 0 {
		t.Errorf("inflight = %d, want 0", n)
	}
}

// 設定の書き方が違っても同じファイルとして扱うこと（FIM の設定に
// `/etc//shadow` のような書き方が入ると、inotify のパスと一致しなくなる）。
func TestSelfReadNormalizesThePath(t *testing.T) {
	done := MarkSelfRead("/etc//shadow-selfread-clean/")
	defer done()
	if !WasSelfRead("/etc/shadow-selfread-clean") {
		t.Error("パスの表記揺れで一致しません")
	}
}

// **ハッシュ計算が記録を残し、読み終えたら閉じること。** ここが繋がって
// いないと、上の仕組みは存在するだけで働きません。
func TestHashFileMarksTheReadAsOurOwn(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "watched.conf")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := hashFile(p); err != nil {
		t.Fatalf("hashFile: %v", err)
	}
	if !WasSelfRead(p) {
		t.Error("hashFile が自分の読み取りとして記録していません")
	}
	selfReadMu.Lock()
	n := selfReads[filepath.Clean(p)].inflight
	selfReadMu.Unlock()
	if n != 0 {
		t.Errorf("hashFile の後も読み取り中のままです (inflight=%d)。記録が永久に残り、他者の読み取りを飲み込み続けます", n)
	}
}
