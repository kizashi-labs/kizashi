package collector

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// **変わっていないファイルを毎回読み直さない。**
//
// 以前は 60 秒ごとに全対象を開いて SHA-256 を計算し直していた。検証端末
// ENDPOINT-02 では System32 直下＋SysWOW64 直下の 2.61 GB を毎分読み、62 時間で
// 9,747 GB・CPU は 1 コアの 148%（2026-10-18 実測）。

// fimFixture は dir 直下を監視する FIMCollector と、ハッシュ計算の回数を返す。
func fimFixture(t *testing.T, clock *time.Time) (*FIMCollector, string, *int64) {
	t.Helper()
	dir := t.TempDir()
	for _, n := range []string{"a.dll", "b.dll", "c.dll"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("orig-"+n), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var hashes int64
	orig := hashFileFn
	hashFileFn = func(p string) (string, error) { atomic.AddInt64(&hashes, 1); return orig(p) }
	t.Cleanup(func() { hashFileFn = orig })

	f := NewFIMCollector(&captureSender{}, "agent-1", time.Minute)
	f.rules = []FIMRule{{Path: dir, Recursive: false}}
	f.now = func() time.Time { return *clock }
	return f, dir, &hashes
}

func TestUnchangedFilesAreNotReHashed(t *testing.T) {
	clock := time.Unix(1_800_000_000, 0)
	f, _, hashes := fimFixture(t, &clock)
	f.seedHashes()
	seeded := atomic.LoadInt64(hashes)
	if seeded != 3 {
		t.Fatalf("初回の基準づくりで %d 回、want 3", seeded)
	}
	for range 5 { // 5 分ぶん
		clock = clock.Add(time.Minute)
		f.scan(context.Background())
	}
	if n := atomic.LoadInt64(hashes) - seeded; n != 0 {
		t.Fatalf("変わっていない 3 ファイルを %d 回読み直しました。**毎分全件を読んでいます**", n)
	}
}

func TestChangedFileIsStillDetected(t *testing.T) {
	clock := time.Unix(1_800_000_000, 0)
	f, dir, _ := fimFixture(t, &clock)
	s := f.sender.(*captureSender)
	f.seedHashes()
	p := filepath.Join(dir, "b.dll")
	if err := os.WriteFile(p, []byte("tampered-content!"), 0o644); err != nil {
		t.Fatal(err)
	}
	// 更新時刻を確実に動かす（ファイルシステムの時刻の粒度に左右されないように）
	if err := os.Chtimes(p, time.Now().Add(time.Minute), time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(time.Minute)
	f.scan(context.Background())
	if s.fimPaths()[p] != "modified" {
		t.Fatalf("書き換えたファイルを modified として報告していません: %v", s.fimPaths())
	}
}

// サイズを変えずに中身を書き換え、更新時刻を元に戻した改ざんは、毎分の確認では
// 見えない。**全件を計算し直す周回（fullEvery）で拾う。**
func TestTimestompedChangeIsCaughtByTheFullRehash(t *testing.T) {
	clock := time.Unix(1_800_000_000, 0)
	f, dir, _ := fimFixture(t, &clock)
	s := f.sender.(*captureSender)
	f.seedHashes()
	p := filepath.Join(dir, "a.dll")
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("evil-a.dll"), 0o644); err != nil { // 同じ長さ（10 バイト）
		t.Fatal(err)
	}
	if err := os.Chtimes(p, fi.ModTime(), fi.ModTime()); err != nil { // 時刻を戻す
		t.Fatal(err)
	}
	clock = clock.Add(time.Minute)
	f.scan(context.Background())
	if s.fimPaths()[p] == "modified" {
		t.Fatal("毎分の確認で時刻を戻した改ざんが見えています（前提が崩れた。試験を見直すこと）")
	}
	clock = clock.Add(fimFullRehashEvery)
	f.scan(context.Background())
	if s.fimPaths()[p] != "modified" {
		t.Fatalf("全件の計算し直しで、時刻を戻した改ざんを拾えていません: %v", s.fimPaths())
	}
}
