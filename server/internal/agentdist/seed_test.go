package agentdist

import (
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, p, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatalf("準備できません: %v", err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatalf("準備できません: %v", err)
	}
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("%s を読めません: %v", p, err)
	}
	return string(b)
}

// イメージが焼いた配布物が、配布ディレクトリへ出ること。
func TestSeedCopiesBakedBinaries(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	write(t, filepath.Join(src, "edr-agent-linux-amd64"), "AGENT-1.4.0")
	write(t, filepath.Join(src, "edr-agent-linux-amd64.sha256"), "abc  edr-agent-linux-amd64")

	if _, err := Seed(src, dst); err != nil {
		t.Fatalf("展開に失敗しました: %v", err)
	}
	if got := read(t, filepath.Join(dst, "edr-agent-linux-amd64")); got != "AGENT-1.4.0" {
		t.Errorf("配布物が出ていません: %q", got)
	}
}

// **署名済みマニフェストを消さないこと。**
//
// これがこの仕組みの目的そのものです。`release.json.sig` はオフラインの鍵で
// 付けるので配布ディレクトリにしか存在せず、**消せば自動更新が 404 で止まります。**
// 「イメージの内容に揃える」つもりで掃除すると、署名を消すことになります。
func TestSeedKeepsFilesTheImageDoesNotProduce(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	write(t, filepath.Join(src, "edr-agent-linux-amd64"), "AGENT-1.4.0")

	// 署名成果物と、別ワークフローが配る防御版。
	write(t, filepath.Join(dst, "release.json"), `{"version":"1.4.0"}`)
	write(t, filepath.Join(dst, "release.json.sig"), "SIGNATURE")
	write(t, filepath.Join(dst, "edr-agent-windows-amd64-prevention.exe"), "PREVENTION")

	if _, err := Seed(src, dst); err != nil {
		t.Fatalf("展開に失敗しました: %v", err)
	}
	for name, want := range map[string]string{
		"release.json":                           `{"version":"1.4.0"}`,
		"release.json.sig":                       "SIGNATURE",
		"edr-agent-windows-amd64-prevention.exe": "PREVENTION",
	} {
		if got := read(t, filepath.Join(dst, name)); got != want {
			t.Errorf("%s が失われた/書き換えられました: %q", name, got)
		}
	}
}

// イメージが作る名前については、イメージ側が正であること。
//
// api は自分のビルド版を「最新版」として提示します。**配るバイナリが別ビルドの
// ままだと、提示した版と実際の中身がずれます** —— それがまさに更新を壊す形です。
func TestSeedOverwritesStaleBinaryOfTheSameName(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	write(t, filepath.Join(src, "edr-agent-linux-amd64"), "AGENT-1.4.0")
	write(t, filepath.Join(dst, "edr-agent-linux-amd64"), "AGENT-1.3.9-OLD")

	if _, err := Seed(src, dst); err != nil {
		t.Fatalf("展開に失敗しました: %v", err)
	}
	if got := read(t, filepath.Join(dst, "edr-agent-linux-amd64")); got != "AGENT-1.4.0" {
		t.Errorf("古い配布物が残っています: %q", got)
	}
}

// 中身が同じなら書き直さないこと（再起動のたびに全部書き換えない）。
func TestSeedLeavesIdenticalFilesAlone(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	write(t, filepath.Join(src, "edr-agent-linux-amd64"), "SAME")
	write(t, filepath.Join(dst, "edr-agent-linux-amd64"), "SAME")

	before, err := os.Stat(filepath.Join(dst, "edr-agent-linux-amd64"))
	if err != nil {
		t.Fatalf("準備できません: %v", err)
	}
	if _, err := Seed(src, dst); err != nil {
		t.Fatalf("展開に失敗しました: %v", err)
	}
	after, err := os.Stat(filepath.Join(dst, "edr-agent-linux-amd64"))
	if err != nil {
		t.Fatalf("stat できません: %v", err)
	}
	if !before.ModTime().Equal(after.ModTime()) {
		t.Error("同じ中身なのに書き直しています")
	}
}

// 焼き込みが無い環境（配布物を持たないイメージ、開発時のローカル実行）では
// 何もせず、エラーにもしないこと。
func TestSeedIsANoOpWithoutBakedDir(t *testing.T) {
	dst := t.TempDir()
	write(t, filepath.Join(dst, "release.json.sig"), "SIGNATURE")

	if _, err := Seed(filepath.Join(t.TempDir(), "does-not-exist"), dst); err != nil {
		t.Fatalf("焼き込みが無いだけでエラーになりました: %v", err)
	}
	if got := read(t, filepath.Join(dst, "release.json.sig")); got != "SIGNATURE" {
		t.Error("焼き込みが無いのに配布ディレクトリを触っています")
	}
}
