package logging

import (
	"io"
	"os"
)

// WithStdStream returns a writer for own that also mirrors to std (os.Stdout or
// os.Stderr) — unless std has been redirected to a regular file.
//
// **ファイルへリダイレクトされた std には複製しません。** サービス管理側が
// stdout/stderr を通常ファイルに向けている（launchd の StandardOutPath、
// systemd の StandardOutput=append:）とき、そのファイルは誰も回転させません。
// プロセスは自分のログを own（RotatingFile）に書いているので、std へ全行を
// 複製すると、回転しないファイルが own と同じ速さで増え続けました。
// newsyslog で回しても、launchd が開いた fd は改名後のファイルを指したまま
// なので止まりません。
//
// 端末・パイプ（docker logs、親プロセスの捕捉）・ソケット（journald）には
// 今までどおり複製します。そちらは読む側が回転・破棄を受け持ちます。
//
// std を Stat できないとき（Windows サービスの無効なハンドル）は複製先に
// 残します。BestEffort が個別の失敗を握り潰すので、own は必ず書かれます。
func WithStdStream(std *os.File, own io.Writer) *BestEffort {
	if redirectedToFile(std) {
		return &BestEffort{Writers: []io.Writer{own}}
	}
	return &BestEffort{Writers: []io.Writer{std, own}}
}

func redirectedToFile(f *os.File) bool {
	if f == nil {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode().IsRegular()
}
