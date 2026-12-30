//go:build windows

package windows

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// 読んでいる最中でも、他者がファイルを rename / delete できること。
//
// **Go の os.Open は Windows で FILE_SHARE_DELETE を付けません。** 開いている
// あいだ、そのファイルは rename も delete もできなくなります（相手には
// ERROR_SHARING_VIOLATION が返ります）。
//
// エージェントは監視対象の変更を検知するたびにハッシュを計算します。既定の
// 監視先には C:\ProgramData / C:\Windows\System32 / C:\Users が subtree で
// 入っているので、**そこで動く他のソフトの正常な操作を妨げます。**
//
// 2026-09-01、検証端末で実際に踏みました。SSM が自分の作業ファイルを
// 差し替えられず繰り返し失敗し、このセッション中ずっと不安定でした:
//
//	rename …\SSM\…\tmp\master-… → master-…:
//	The process cannot access the file because it is being used by another process.
//
// **EDR が他のソフトを壊すのは、検知が漏れるより悪いことです。**
func TestOpenSharedReadDoesNotBlockRename(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(src, []byte("payload"), 0o644); err != nil {
		t.Fatalf("準備できません: %v", err)
	}

	f, err := openSharedRead(src)
	if err != nil {
		t.Fatalf("開けません: %v", err)
	}
	defer f.Close()

	// 開いたまま、別の名前へ移せること。
	dst := filepath.Join(dir, "moved.bin")
	if err := os.Rename(src, dst); err != nil {
		t.Fatalf("読み出し中に rename できませんでした: %v\n"+
			"  **ハッシュ計算のあいだ、他のソフトの操作を妨げています**", err)
	}

	// 開いたまま、消せること。
	if err := os.Remove(dst); err != nil {
		t.Errorf("読み出し中に delete できませんでした: %v", err)
	}
}

// 対照: os.Open だと妨げること。
//
// 「os.Open で十分では」と思ったときに、ここを読めば分かるようにします。
// **前提が変わって os.Open でも通るようになったら、この検査が教えます。**
func TestPlainOpenBlocksRename(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "target.bin")
	if err := os.WriteFile(src, []byte("payload"), 0o644); err != nil {
		t.Fatalf("準備できません: %v", err)
	}

	f, err := os.Open(src)
	if err != nil {
		t.Fatalf("開けません: %v", err)
	}
	defer f.Close()

	if err := os.Rename(src, filepath.Join(dir, "moved.bin")); err == nil {
		t.Skip("os.Open でも rename できました（Go の既定が変わった可能性）。" +
			"openSharedRead の必要性を見直してください")
	}
}

// 読み終わった内容が正しいこと（共有を許しても中身は同じ）。
func TestOpenSharedReadReturnsContents(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "x.bin")
	want := "hello-shared"
	if err := os.WriteFile(p, []byte(want), 0o644); err != nil {
		t.Fatalf("準備できません: %v", err)
	}
	f, err := openSharedRead(p)
	if err != nil {
		t.Fatalf("開けません: %v", err)
	}
	defer f.Close()

	b := make([]byte, 64)
	n, _ := f.Read(b)
	if string(b[:n]) != want {
		t.Errorf("読み出した内容が違います: %q", string(b[:n]))
	}
}

// ハッシュ計算が os.Open を使っていないこと。
//
// **共有つきで開く関数を用意しても、呼んでいなければ同じです。**
func TestHashPathsUseSharedOpen(t *testing.T) {
	for _, f := range []string{"file_collector.go", "process_etw.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Errorf("%s を読めません: %v", f, err)
			continue
		}
		// コメントは除く。説明文にも os.Open と書くので。
		var code strings.Builder
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "//") {
				continue
			}
			code.WriteString(line)
			code.WriteString("\n")
		}
		if regexp.MustCompile(`os\.Open\(`).MatchString(code.String()) {
			t.Errorf("%s が os.Open を使っています。"+
				"**ハッシュ計算のあいだ、他のソフトの rename / delete を妨げます** —— "+
				"openSharedRead を使ってください", f)
		}
	}
}
