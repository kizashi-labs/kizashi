package logging

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// std が通常ファイルへリダイレクトされているときは、そこへ複製しないこと。
//
// launchd の StandardOutPath（と systemd の StandardOutput=append:）は通常
// ファイルで、誰も回転させません。プロセスは全行を自分の回転するログにも
// 書くので、そこへ複製すると回転しないファイルが同じ速さで増え続けました。
func TestWithStdStreamSkipsARedirectedFile(t *testing.T) {
	std, err := os.Create(filepath.Join(t.TempDir(), "watchdog-stdout.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer std.Close()
	var own bytes.Buffer

	if _, err := WithStdStream(std, &own).Write([]byte("line\n")); err != nil {
		t.Fatal(err)
	}
	st, err := std.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() != 0 {
		t.Errorf("通常ファイルの std に %d バイト書きました。"+
			"**誰も回転させないファイルが、ログと同じ速さで増えます**", st.Size())
	}
	if own.String() != "line\n" {
		t.Errorf("own に書かれていません: %q", own.String())
	}
}

// 端末以外でも、パイプ（docker logs、親プロセスの捕捉）やソケット（journald）
// には今までどおり複製すること。そちらは読む側が回転・破棄を受け持ちます。
func TestWithStdStreamKeepsAPipe(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var own bytes.Buffer

	if _, err := WithStdStream(w, &own).Write([]byte("line\n")); err != nil {
		t.Fatal(err)
	}
	w.Close()
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "line\n" {
		t.Errorf("パイプの std に複製されていません: %q（docker logs や journald から読めなくなります）", got)
	}
	if own.String() != "line\n" {
		t.Errorf("own に書かれていません: %q", own.String())
	}
}

// std が使えない（閉じた・無効なハンドル）ときも、own には書くこと。
// Windows サービスの os.Stdout がこの形です。
func TestWithStdStreamStillWritesOwnWhenStdIsBroken(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	w.Close()
	var own bytes.Buffer

	if _, err := WithStdStream(w, &own).Write([]byte("line\n")); err != nil {
		t.Fatalf("ログの失敗を呼び出し側へ返しています: %v", err)
	}
	if own.String() != "line\n" {
		t.Errorf("std が壊れていると own に書かれません: %q", own.String())
	}
}

// ログを組み立てる 3 か所が WithStdStream を通っていること。
// 1 か所だけ BestEffort{os.Stdout, …} に戻ると、その出力だけが回転しない
// ファイルを膨らませ続けます。
func TestStdStreamMirrorsGoThroughWithStdStream(t *testing.T) {
	for _, p := range []string{
		filepath.Join("..", "..", "cmd", "agent", "logwriter.go"),
		filepath.Join("..", "..", "cmd", "watchdog", "logfile.go"),
		filepath.Join("..", "..", "cmd", "watchdog", "agentoutput.go"),
	} {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Errorf("%s を読めません: %v", p, err)
			continue
		}
		src := string(b)
		if !strings.Contains(src, "logging.WithStdStream(") {
			t.Errorf("%s が logging.WithStdStream を使っていません", p)
		}
		for _, bad := range []string{"io.Writer{os.Stdout,", "io.Writer{os.Stderr,"} {
			if strings.Contains(src, bad) {
				t.Errorf("%s が %s で std へ無条件に複製しています。"+
					"logging.WithStdStream を使ってください", p, bad)
			}
		}
	}
}
