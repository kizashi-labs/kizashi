package agentdist

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// buildTiny は、指定のタグと版で小さな Go のバイナリを建てて返します。
// **固定のテストデータは使えません** —— 確かめたいのは「焼いたときのタグが
// 後から読めること」で、それは本物の buildinfo でしか確かめられません。
//
// 同じ組み合わせは使い回します。**毎回焼くと 1 回の走行が 2 分近くかかり、
// 走らせるのが億劫な検査は、やがて走らなくなります。**
var (
	tinyMu    sync.Mutex
	tinyCache = map[string]string{}
	tinyDirs  []string
)

// 使い回す以上、後片付けは**パッケージ全体の終わりに**します。部分検査ごとの
// t.Cleanup に任せると、先に終わった検査がまだ使われているものを消します
// （実際に踏みました）。
func TestMain(m *testing.M) {
	code := m.Run()
	for _, d := range tinyDirs {
		_ = os.RemoveAll(d)
	}
	os.Exit(code)
}

func buildTiny(t *testing.T, tags, version string) string {
	t.Helper()
	key := tags + "|" + version
	tinyMu.Lock()
	defer tinyMu.Unlock()
	if p, ok := tinyCache[key]; ok {
		return p
	}
	dir, err := os.MkdirTemp("", "tiny")
	if err != nil {
		t.Fatal(err)
	}
	tinyDirs = append(tinyDirs, dir)
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module tiny\n\ngo 1.21\n")
	write("main.go", "package main\n\nvar version = \"dev\"\n\nfunc main() { _ = version }\n")

	out := filepath.Join(dir, "tiny")
	args := []string{"build", "-ldflags", "-s -w -X main.version=" + version}
	if tags != "" {
		args = append(args, "-tags", tags)
	}
	args = append(args, "-o", out, ".")
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod", "GOWORK=off")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("この環境では Go のビルドができません（%v）: %s", err, b)
	}
	tinyCache[key] = out
	return out
}

// 焼いたタグと版が、`-s -w` で削った後も読めること。
// **これが読めないと、以下の判定はすべて成り立ちません。**
func TestReadBuildSeesTagsAfterStripping(t *testing.T) {
	p := buildTiny(t, "ebpf,prevention", "1.4.27")
	f, ok := readBuild(p)
	if !ok {
		t.Fatal("buildinfo が読めません")
	}
	if !f.enforcing {
		t.Errorf("prevention を含むのに enforcing=false（tags=%q）", f.tags)
	}
	if f.version != "1.4.27" {
		t.Errorf("version = %q, want 1.4.27", f.version)
	}
}

func TestKeepsDestination(t *testing.T) {
	plain := func(v string) string { return buildTiny(t, "ebpf", v) }
	enforcing := func(v string) string { return buildTiny(t, "ebpf,prevention", v) }

	cases := []struct {
		name     string
		src, dst string
		want     bool
		why      string
	}{
		{"配っている方が強く、版も同じなら残す", plain("1.4.26"), enforcing("1.4.26"), true,
			"イメージの複製で LSM 強制版を潰さない"},
		{"配っている方が強くても、版が落ちていれば譲る", plain("1.4.27"), enforcing("1.4.26"), false,
			"提示する版と配る中身がずれる方が更新を壊す"},
		{"配っている方が強く、版が新しければ残す", plain("1.4.26"), enforcing("1.4.27"), true, ""},
		{"どちらも通常版なら従来どおり", plain("1.4.26"), plain("1.4.27"), false, ""},
		{"イメージの方が強ければ従来どおり", enforcing("1.4.27"), plain("1.4.26"), false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := keepsDestination(c.src, c.dst)
			if got != c.want {
				t.Errorf("keepsDestination = %v, want %v (%s)", got, c.want, c.why)
			}
		})
	}
}

// Go のバイナリでないもの（.sha256 や設定ファイル）では、判定は働かないこと。
func TestKeepsDestinationIgnoresNonBinaries(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "release.json")
	dst := filepath.Join(dir, "release-dst.json")
	if err := os.WriteFile(src, []byte(`{"a":1}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte(`{"a":2}`), 0o644); err != nil {
		t.Fatal(err)
	}
	got := keepsDestination(src, dst)
	if got {
		t.Error("Go のバイナリでないものを守ってはいけません")
	}
}

// **守った本体の .sha256 も守ること。**
// 本体を残して .sha256 だけイメージのものに差し替えると、配っている中身が
// 「一致しません」と報告され、守った意味が消えます。
func TestSha256FollowsThePreservedBinary(t *testing.T) {
	dir := t.TempDir()
	srcDir, dstDir := filepath.Join(dir, "baked"), filepath.Join(dir, "served")
	for _, d := range []string{srcDir, dstDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	name := "edr-agent-linux-amd64-ebpf"
	copyTo := func(from, to string) {
		b, err := os.ReadFile(from)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(to, b, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	copyTo(buildTiny(t, "ebpf", "1.4.26"), filepath.Join(srcDir, name))
	copyTo(buildTiny(t, "ebpf,prevention", "1.4.26"), filepath.Join(dstDir, name))
	if err := os.WriteFile(filepath.Join(srcDir, name+".sha256"), []byte("baked\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dstDir, name+".sha256"), []byte("served\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	written, err := Seed(srcDir, dstDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range written {
		if strings.HasPrefix(w, name) {
			t.Errorf("%s を書き換えました。守った本体と添えものは残すべきです", w)
		}
	}
	got, err := os.ReadFile(filepath.Join(dstDir, name+".sha256"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(got)) != "served" {
		t.Errorf(".sha256 = %q, want served（本体に従うこと）", got)
	}
}

// Seed 全体として、強制版が起動のたびに消えないこと（これが元の不具合）。
func TestSeedDoesNotReplaceEnforcingBuild(t *testing.T) {
	dir := t.TempDir()
	srcDir, dstDir := filepath.Join(dir, "baked"), filepath.Join(dir, "served")
	for _, d := range []string{srcDir, dstDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	name := "edr-agent-linux-amd64-ebpf"
	b, err := os.ReadFile(buildTiny(t, "ebpf", "1.4.26"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, name), b, 0o755); err != nil {
		t.Fatal(err)
	}
	enf, err := os.ReadFile(buildTiny(t, "ebpf,prevention", "1.4.26"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dstDir, name), enf, 0o755); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 3; i++ { // 起動のたびに消えないこと
		if _, err := Seed(srcDir, dstDir); err != nil {
			t.Fatal(err)
		}
	}
	after, err := os.ReadFile(filepath.Join(dstDir, name))
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(enf) {
		t.Error("LSM 強制版がイメージの複製で上書きされました（元の不具合）")
	}
	f, ok := readBuild(filepath.Join(dstDir, name))
	if !ok || !f.enforcing {
		t.Errorf("配布ディレクトリの中身が防御版でなくなりました（tags=%q）", f.tags)
	}
}
