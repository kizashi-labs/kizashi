package keyfile

import (
	"bytes"
	"crypto/sha256"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// **2 回呼んでも同じ鍵が返ること。**
//
// 作り直すと、その鍵で暗号化済みの退避データがまとめて読めなくなります
// （未送信のテレメトリが消える）。起動のたびに新しい鍵を作る実装は、
// 一見動いて見えるので**気づくのが遅れます**。
func TestLoadOrCreateRandomIsStable(t *testing.T) {
	p := filepath.Join(t.TempDir(), "buffer.key")
	first, err := LoadOrCreateRandom(p, 32)
	if err != nil {
		t.Fatalf("1 回目: %v", err)
	}
	second, err := LoadOrCreateRandom(p, 32)
	if err != nil {
		t.Fatalf("2 回目: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("2 回目で別の鍵が返りました。**既存の退避データが読めなくなります**")
	}
	if len(first) != 32 {
		t.Fatalf("鍵が %d バイトです", len(first))
	}
}

// **鍵が公開情報から再現できないこと。**
//
// 以前は `SHA256("edr-agent-buffer-key-v1:" + agentID)` でした。agent ID は
// config.toml に平文、コンソールにも表示され、取り込み口 9091 は平文です。
// つまり**鍵が公開情報から再現できました**。
func TestLoadOrCreateRandomIsNotDerivedFromAnything(t *testing.T) {
	dir := t.TempDir()
	a, err := LoadOrCreateRandom(filepath.Join(dir, "a.key"), 32)
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadOrCreateRandom(filepath.Join(dir, "b.key"), 32)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("別のファイルで同じ鍵が返りました。乱数ではありません")
	}
	// 旧方式の導出値と一致しないこと（path から導出する実装への後戻りを弾く）。
	derived := sha256.Sum256([]byte("edr-agent-buffer-key-v1:" + filepath.Join(dir, "a.key")))
	if bytes.Equal(a, derived[:]) {
		t.Fatal("鍵が path から導出されています")
	}
}

// 長さが違う既存ファイルは**作り直さず**に報告すること。
//
// ここで黙って作り直すと、壊れた鍵を自分で上書きして、既存の退避データを
// 読めなくしたうえで「正常に起動した」ように見えます。
func TestLoadOrCreateRandomDoesNotSilentlyReplaceAWrongSizedKey(t *testing.T) {
	p := filepath.Join(t.TempDir(), "buffer.key")
	if err := os.WriteFile(p, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateRandom(p, 32); err == nil {
		t.Fatal("長さの違う鍵を黙って受け入れました")
	}
	b, err := os.ReadFile(p)
	if err != nil || string(b) != "short" {
		t.Fatalf("既存のファイルを書き換えました: %q (%v)", b, err)
	}
}

// 作った鍵が他人に読めないこと（Unix）。
func TestLoadOrCreateRandomIsOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows は DACL で守る。keyfile_windows_test.go が見る")
	}
	p := filepath.Join(t.TempDir(), "buffer.key")
	if _, err := LoadOrCreateRandom(p, 32); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if mode := fi.Mode().Perm(); mode&0o077 != 0 {
		t.Fatalf("鍵が他人から読めます: %04o", mode)
	}
}
