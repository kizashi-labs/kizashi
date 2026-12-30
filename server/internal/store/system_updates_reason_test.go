package store

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// 検証EC2 の offline-verify-1 (2026-08-21) で実際に起きた回帰。
//
// `docker compose up` は進捗 (Container X Recreate / Started …) を延々と
// 吐き、本当のエラーは最後の数行にある。頭から 1000 バイトで切っていた
// ため、保存された理由は**すべて進捗行**で、失敗の原因は 1 文字も
// 残っていなかった。画面には「何が起きたか分からない赤い文字の塊」だけが
// 出ていた。
func TestTruncateReason_KeepsTheErrorAtTheTail(t *testing.T) {
	const realError = "Error response from daemon: driver failed programming external connectivity"

	var b strings.Builder
	b.WriteString("compose up: docker compose up: ")
	// 実物と同じく、進捗行で 1000 文字をゆうに超えさせる。
	for i := 0; i < 120; i++ {
		b.WriteString(" Container kizashi-detection  Recreated\n")
	}
	b.WriteString(realError)
	in := b.String()

	if len(in) <= failedReasonLimit {
		t.Fatalf("前提が崩れています: 入力 %d 文字は上限 %d を超えていません", len(in), failedReasonLimit)
	}

	got := truncateReason(in)

	if utf8.RuneCountInString(got) > failedReasonLimit {
		t.Errorf("結果が %d ルーン、上限 %d を超えています", utf8.RuneCountInString(got), failedReasonLimit)
	}
	if !strings.Contains(got, realError) {
		t.Errorf("末尾のエラーが落ちています。\n結果の末尾: %q", got[max(0, len(got)-200):])
	}
	// step の接頭辞は運用者が「どの段階で落ちたか」を知る手がかりなので残す。
	if !strings.HasPrefix(got, "compose up: ") {
		t.Errorf("step の接頭辞が落ちています: %q", got[:min(40, len(got))])
	}
}

// reason[:1000] はバイト単位の切り出しだった。日本語を含む理由だと
// 多バイト文字の途中で切れて不正な UTF-8 になり、PostgreSQL が 22021
// (invalid byte sequence for encoding "UTF8") で書き込みを拒む。
// そうなると MarkFailed 自体が失敗し、行は 'applying' のまま残る。
func TestTruncateReason_NeverProducesInvalidUTF8(t *testing.T) {
	// 3 バイト文字だけで作ると、1000 バイト目は必ず文字の途中に落ちる。
	in := "ヘルスチェックがタイムアウトしました。" + strings.Repeat("あ", 2000) + "末尾の原因"

	got := truncateReason(in)

	if !utf8.ValidString(got) {
		t.Fatal("不正な UTF-8 を返しています (PostgreSQL が 22021 で書き込みを拒みます)")
	}
	if utf8.RuneCountInString(got) > failedReasonLimit {
		t.Errorf("結果が %d ルーン、上限 %d を超えています", utf8.RuneCountInString(got), failedReasonLimit)
	}
	if !strings.Contains(got, "末尾の原因") {
		t.Error("末尾が落ちています")
	}

	// 参考: 旧実装 (バイト切り) が本当に壊れることを示す。
	if utf8.ValidString(in[:failedReasonLimit]) {
		t.Fatal("前提が崩れています: この入力ではバイト切りでも壊れません")
	}
}

// 上限以下の理由はそのまま通す。
func TestTruncateReason_ShortReasonUnchanged(t *testing.T) {
	in := "health check timeout after compose up"
	if got := truncateReason(in); got != in {
		t.Errorf("truncateReason(%q) = %q, want そのまま", in, got)
	}
}
