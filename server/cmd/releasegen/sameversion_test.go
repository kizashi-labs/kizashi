package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/updater"
)

const commitA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const commitB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

// writeList は dir に配布物 1 つと release.json を置く（署名は付けない。
// 突き合わせは署名を見ない —— 署名は前段の runCheck が見る）。
func writeList(t *testing.T, version, content, commit, by string) string {
	t.Helper()
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "edr-agent-linux-amd64"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	notes := "n"
	if commit != "" {
		var err error
		if notes, err = updater.AppendBuildProvenance(notes, updater.BuildProvenance{Commit: commit, BuiltBy: by}); err != nil {
			t.Fatal(err)
		}
	}
	m, err := updater.BuildReleaseManifest(d, version, notes, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := updater.MarshalReleaseManifest(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, updater.ReleaseManifestName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return d
}

func guard(t *testing.T, incoming, current, version string) (int, string) {
	t.Helper()
	var b bytes.Buffer
	rc := runSameVersionGuard(&b, incoming, current, version)
	return rc, b.String()
}

// 2026-11-20 の 1.4.50 の形: 同じ版番号を別のセッションが別の SHA から組んだ。
func TestSameVersionDifferentContentIsRefused(t *testing.T) {
	cur := writeList(t, "1.4.50", "without-2041", commitA, "session-a")
	next := writeList(t, "1.4.50", "with-2041", commitB, "session-b")
	rc, out := guard(t, next, cur, "1.4.50")
	if rc != exitSameVersionDifferentContent {
		t.Fatalf("終了コード %d（期待 %d）\n%s", rc, exitSameVersionDifferentContent, out)
	}
	for _, want := range []string{"same_content=false", "edr-agent-linux-amd64", commitA, commitB, "session-a", "session-b"} {
		if !strings.Contains(out, want) {
			t.Errorf("出力に %q がありません（誰がどこから組んだかを並べて出す）:\n%s", want, out)
		}
	}
}

// 中身が同じなら通す（署名のし直し・途中で止まった publish の流し直し）。
func TestSameVersionSameContentPasses(t *testing.T) {
	cur := writeList(t, "1.4.60", "same", commitA, "a")
	next := writeList(t, "1.4.60", "same", commitA, "a")
	if rc, out := guard(t, next, cur, "1.4.60"); rc != 0 || !strings.Contains(out, "same_content=true") {
		t.Errorf("終了コード %d\n%s", rc, out)
	}
}

// 配布中が出どころの記載より前の一覧（1.4.59 まで）でも、中身で判定する。
func TestSameVersionAgainstALegacyListIsJudgedByContent(t *testing.T) {
	cur := writeList(t, "1.4.59", "old", "", "")
	next := writeList(t, "1.4.59", "new", commitB, "b")
	rc, out := guard(t, next, cur, "1.4.59")
	if rc != exitSameVersionDifferentContent || !strings.Contains(out, "（記載なし）") {
		t.Errorf("終了コード %d\n%s", rc, out)
	}
}

func TestNewVersionPasses(t *testing.T) {
	cur := writeList(t, "1.4.59", "old", "", "")
	next := writeList(t, "1.4.60", "new", commitB, "b")
	if rc, out := guard(t, next, cur, "1.4.60"); rc != 0 || !strings.Contains(out, "same_version=false") {
		t.Errorf("終了コード %d\n%s", rc, out)
	}
}

// 配布中の一覧が無い（初回・壊れた配布の修復）なら、言ってから通す。
func TestMissingCurrentListPassesWithANote(t *testing.T) {
	next := writeList(t, "1.4.60", "new", commitB, "b")
	rc, out := guard(t, next, t.TempDir(), "1.4.60")
	if rc != 0 || !strings.Contains(out, "same_version=unknown") {
		t.Errorf("終了コード %d\n%s", rc, out)
	}
}

// --check --current の配線（main から runSameVersionGuard まで届くこと）。
// runCheck は署名の無い一覧を落とすので、ここでは「--current を付けても
// runCheck の失敗（1）が先に返る」ことだけを見る。配れない一覧を突き合わせても
// 意味が無いので、突き合わせは runCheck が通ってからにしてある。
func TestCurrentIsCheckedOnlyAfterTheDeliverabilityCheck(t *testing.T) {
	cur := writeList(t, "1.4.50", "a", commitA, "a")
	next := writeList(t, "1.4.50", "b", commitB, "b")
	rc, _ := runMain(t, "", "--check", next, "--version", "1.4.50", "--current", cur)
	if rc != 1 {
		t.Errorf("終了コード %d（期待 1: 署名の無い一覧は runCheck が先に落とす）", rc)
	}
}

// --dir --commit --built-by が notes の末尾に出どころを書く。
func TestListingWritesProvenanceIntoNotes(t *testing.T) {
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "edr-agent-linux-amd64"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	rc, stderr := runMain(t, "", "--dir", d, "--version", "1.4.60", "--notes", "定例",
		"--commit", commitA, "--built-by", "release-1460")
	if rc != 0 {
		t.Fatalf("終了コード %d: %s", rc, stderr)
	}
	m, err := readManifest(d)
	if err != nil {
		t.Fatal(err)
	}
	p, ok := updater.ParseBuildProvenance(m.Notes)
	if !ok || p.Commit != commitA || p.BuiltBy != "release-1460" || !strings.HasPrefix(m.Notes, "定例\n") {
		t.Errorf("notes=%q", m.Notes)
	}
}

func TestListingRefusesHalfAProvenance(t *testing.T) {
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "edr-agent-linux-amd64"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"--commit", commitA},
		{"--built-by", "x"},
		{"--commit", "short", "--built-by", "x"},
	} {
		a := append([]string{"--dir", d, "--version", "1.4.60"}, args...)
		if rc, _ := runMain(t, "", a...); rc != 2 {
			t.Errorf("%v: 終了コード %d（期待 2）", args, rc)
		}
		if _, err := os.Stat(filepath.Join(d, updater.ReleaseManifestName)); err == nil {
			t.Errorf("%v: 断ったのに release.json を書きました", args)
		}
	}
}

// **終了コード 5 が、プロセスの終了コードとして実際に返ること。**
// publish-remote.sh はこの値で「同じ版番号の別の中身」と「配れない一覧」を分ける。
// 以前は go run で起こしていて、go run は 0 以外をすべて 1 にするので 5 が届かなかった
// （PR #2489 のレビュー）。ここは main を子プロセスで走らせ、本物の終了コードを見る。
func TestSameVersionGuardExitsFiveThroughMain(t *testing.T) {
	t.Setenv(runMainEnv+"_CHECK_OK", "1") // 子プロセスへ渡る（runMain は os.Environ を引き継ぐ）
	cur := writeList(t, "1.4.2", "BUILD", commitA, "a")
	next := writeList(t, "1.4.2", "OTHER BUILD", commitB, "b")

	if rc, stderr := runMain(t, "", "--check", next, "--version", "1.4.2", "--current", cur); rc != exitSameVersionDifferentContent {
		t.Errorf("終了コード %d（期待 %d）: %s", rc, exitSameVersionDifferentContent, stderr)
	}
	// 中身が同じなら 0（同じ一覧どうし）
	if rc, stderr := runMain(t, "", "--check", cur, "--version", "1.4.2", "--current", cur); rc != 0 {
		t.Errorf("同じ一覧どうしで終了コード %d（期待 0）: %s", rc, stderr)
	}
}

// **署名する一覧の出どころは、パスフレーズを尋ねる前に出る。** 端末の無い実行では
// 鍵の読み込み（パスフレーズの問い）で止まるので、そこまでに表示が出ていれば
// 「尋ねる前」である。鍵を読んだ後に出す形（PR #2489 のレビュー）ではここで何も出ない。
func TestSigningShowsProvenanceBeforeAskingThePassphrase(t *testing.T) {
	path, _ := encryptedKey(t)
	d := writeList(t, "1.4.60", "BUILD", commitA, "release-1460")
	code, stderr := runMain(t, testPass+"\n", "--sign", d, "--priv", path, "--by", "session")
	if code == 0 {
		t.Fatalf("端末の無い実行で署名できています: %s", stderr)
	}
	i := strings.Index(stderr, "署名する一覧: 版 1.4.60")
	j := strings.Index(stderr, "端末がありません")
	if i < 0 || !strings.Contains(stderr, "commit="+commitA) || !strings.Contains(stderr, "built_by=release-1460") {
		t.Fatalf("パスフレーズの前に出どころが出ていません:\n%s", stderr)
	}
	if j >= 0 && i > j {
		t.Errorf("出どころがパスフレーズの問いより後に出ています:\n%s", stderr)
	}

	// --dir と --priv を同時に渡したときも同じ
	d2 := t.TempDir()
	if err := os.WriteFile(filepath.Join(d2, "edr-agent-linux-amd64"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, stderr = runMain(t, testPass+"\n", "--dir", d2, "--version", "1.4.60",
		"--commit", commitB, "--built-by", "b", "--priv", path, "--by", "session")
	if !strings.Contains(stderr, "commit="+commitB) {
		t.Errorf("--dir --priv でパスフレーズの前に出どころが出ていません:\n%s", stderr)
	}
}
