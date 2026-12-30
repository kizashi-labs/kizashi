package logging

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

// 常に失敗する書き先。Windows サービスの os.Stdout がこれに相当します。
type failingWriter struct{ n int }

func (f *failingWriter) Write(p []byte) (int, error) {
	f.n++
	return 0, errors.New("handle is invalid")
}

// **先の書き先が失敗しても、後の書き先には書かれること。**
//
// これが無いと、サービス実行で os.Stdout が無効な端末では
// **ログファイルが「存在してサイズ 0」になります。** ファイルがあるので
// 設定できているように見え、中身が無いことに気づくのは読もうとした時です。
// 2026-09-01 に watchdog.log で実際に起きました。
func TestLaterWritersStillGetTheDataWhenAnEarlierOneFails(t *testing.T) {
	bad := &failingWriter{}
	var good bytes.Buffer

	w := &BestEffort{Writers: []io.Writer{bad, &good}}
	if _, err := w.Write([]byte("hello\n")); err != nil {
		t.Fatalf("書き込みがエラーを返しました: %v", err)
	}

	if bad.n == 0 {
		t.Error("失敗する書き先に書こうとしていません")
	}
	if got := good.String(); got != "hello\n" {
		t.Errorf("後続の書き先に届いていません: %q\n"+
			"  **これが io.MultiWriter との違いです** —— MultiWriter は最初の\n"+
			"  エラーで中断するので、無効な stdout の後ろにあるファイルは空のままです", got)
	}
}

// 参考: io.MultiWriter だとどうなるかを固定しておきます。
//
// 「MultiWriter で十分では」と思ったときに、ここを読めば分かるようにします。
func TestMultiWriterStopsAtTheFirstError(t *testing.T) {
	bad := &failingWriter{}
	var good bytes.Buffer

	w := io.MultiWriter(bad, &good)
	if _, err := w.Write([]byte("hello\n")); err == nil {
		t.Fatal("MultiWriter がエラーを返しませんでした（前提が変わっています）")
	}
	if good.Len() != 0 {
		t.Fatal("MultiWriter が後続にも書きました（前提が変わっています）")
	}
}

// すべての書き先に届くこと。
func TestWritesToEveryWriter(t *testing.T) {
	var a, b bytes.Buffer
	w := &BestEffort{Writers: []io.Writer{&a, &b}}
	if _, err := w.Write([]byte("x")); err != nil {
		t.Fatalf("エラー: %v", err)
	}
	if a.String() != "x" || b.String() != "x" {
		t.Errorf("a=%q b=%q", a.String(), b.String())
	}
}

// 書き先が 1 つも成功しなくても、呼び出し元にはエラーを返さないこと。
//
// **ログが書けないことでエージェント本体を止めません。**
func TestNeverFailsTheCaller(t *testing.T) {
	w := &BestEffort{Writers: []io.Writer{&failingWriter{}, &failingWriter{}}}
	n, err := w.Write([]byte(strings.Repeat("y", 10)))
	if err != nil {
		t.Errorf("エラーを返しました: %v", err)
	}
	if n != 10 {
		t.Errorf("書けたバイト数が %d です", n)
	}
}
