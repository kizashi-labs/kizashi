package logging

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// ログの組み立てに io.MultiWriter を使っていないこと。
//
// **MultiWriter は最初のエラーで中断します。** ログの書き先の先頭は
// os.Stdout で、Windows サービスではそれが無効なハンドルなので、
// **後ろにあるファイルには一切書かれません。** それでもファイル自体は
// 作られるので、`watchdog.log` が「存在してサイズ 0」という、設定できて
// いるようにしか見えない状態になります（2026-09-01 実測）。
//
// 同じ判断を 2 箇所で書くと片方だけ直るので、BestEffort に寄せました。
// この検査は、次に誰かが MultiWriter で組み直すのを止めます。
func TestLoggersDoNotUseMultiWriter(t *testing.T) {
	targets := []string{
		filepath.Join("..", "..", "cmd", "agent", "logwriter.go"),
		filepath.Join("..", "..", "cmd", "watchdog", "logfile.go"),
	}
	re := regexp.MustCompile(`io\.MultiWriter\(`)

	checked := 0
	for _, p := range targets {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Errorf("%s を読めません: %v", p, err)
			continue
		}
		checked++
		src := string(b)
		if re.MatchString(src) {
			t.Errorf("%s が io.MultiWriter でログを組んでいます。\n"+
				"  **最初のエラーで中断するので、無効な stdout の後ろにある\n"+
				"  ファイルは空のままになります**。logging.BestEffort を使ってください", p)
		}
		// WithStdStream は BestEffort を組んで返します（stdstream.go）。
		if !strings.Contains(src, "BestEffort{") && !strings.Contains(src, "logging.WithStdStream(") {
			t.Errorf("%s が BestEffort を使っていません。"+
				"ログの書き先が 1 つでも失敗すると、残りが落ちる組み方かもしれません", p)
		}
	}
	// **1 つも見ていないなら緑ではありません。**
	if checked != len(targets) {
		t.Fatalf("%d/%d しか走査できませんでした", checked, len(targets))
	}
}
