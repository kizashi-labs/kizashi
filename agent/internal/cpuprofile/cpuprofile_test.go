package cpuprofile

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 依頼が無ければ何もしない —— 30 秒ごとに回るので、ここで何か書くと端末を汚す。
func TestNoRequestNoProfile(t *testing.T) {
	dir := t.TempDir()
	if _, ok := Serve(context.Background(), dir, 10*time.Millisecond); ok {
		t.Fatal("依頼が無いのに測りました")
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("依頼が無いのに何か書きました: %v", ents)
	}
}

// 依頼があれば 1 回だけ測り、依頼を消す（消さないと 30 秒ごとに測り続ける）。
func TestRequestIsServedOnce(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, RequestFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out, ok := Serve(context.Background(), dir, 50*time.Millisecond)
	if !ok {
		t.Fatal("依頼があるのに測りませんでした")
	}
	if fi, err := os.Stat(out); err != nil || fi.Size() == 0 {
		t.Fatalf("結果が空か無い: %v %v", fi, err)
	}
	if _, err := os.Stat(filepath.Join(dir, RequestFile)); !os.IsNotExist(err) {
		t.Fatal("依頼ファイルが残っています。次の確認でまた測ります")
	}
	if _, ok := Serve(context.Background(), dir, 10*time.Millisecond); ok {
		t.Fatal("1 回の依頼で 2 回測りました")
	}
}

// 結果は keep 件だけ残す —— 依頼の連打でディスクを埋めない。
func TestOldProfilesArePruned(t *testing.T) {
	dir := t.TempDir()
	for _, ts := range []string{"20260101T000000Z", "20260102T000000Z", "20260103T000000Z", "20260104T000000Z"} {
		if err := os.WriteFile(filepath.Join(dir, prefix+ts+suffix), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	origStart, origStop := startFn, stopFn
	startFn = func(w io.Writer) error { _, err := w.Write([]byte("p")); return err }
	stopFn = func() {}
	t.Cleanup(func() { startFn, stopFn = origStart, origStop })

	if err := os.WriteFile(filepath.Join(dir, RequestFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := Serve(context.Background(), dir, time.Millisecond); !ok {
		t.Fatal("測りませんでした")
	}
	ents, _ := os.ReadDir(dir)
	var left []string
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), prefix) {
			left = append(left, e.Name())
		}
	}
	if len(left) != keep {
		t.Fatalf("%d 件残っています、want %d: %v", len(left), keep, left)
	}
	for _, n := range left {
		if strings.Contains(n, "20260101") || strings.Contains(n, "20260102") {
			t.Fatalf("新しい方を消しました: %v", left)
		}
	}
}
