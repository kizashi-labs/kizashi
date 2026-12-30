package logging

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 上限を超えたら回ること。
//
// **これが無かったので、ログは端末の稼働期間ぶん伸び続けていました。**
func TestRotatesAtMaxSize(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "agent.log")

	// 1 MB 上限、控え 2 本。
	r, err := NewRotatingFile(p, 1, 2)
	if err != nil {
		t.Fatalf("開けません: %v", err)
	}
	defer r.Close()

	line := []byte(strings.Repeat("x", 64*1024) + "\n") // 64 KB
	for i := 0; i < 40; i++ {                           // 合計 2.5 MB 相当
		if _, err := r.Write(line); err != nil {
			t.Fatalf("書けません: %v", err)
		}
	}

	st, err := os.Stat(p)
	if err != nil {
		t.Fatalf("本体がありません: %v", err)
	}
	if st.Size() > 1024*1024 {
		t.Errorf("本体が上限を超えています: %d バイト（上限 1 MB）。**回っていません**", st.Size())
	}
	if _, err := os.Stat(p + ".1"); err != nil {
		t.Errorf("控え .1 がありません: %v。回した形跡がありません", err)
	}
}

// 控えは maxBackups 本までで、それ以上は捨てること。
//
// 捨てないと、**回っていてもディスクは同じ速さで埋まります。**
func TestKeepsOnlyMaxBackups(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "agent.log")

	r, err := NewRotatingFile(p, 1, 2)
	if err != nil {
		t.Fatalf("開けません: %v", err)
	}
	defer r.Close()

	line := []byte(strings.Repeat("y", 64*1024) + "\n")
	for i := 0; i < 100; i++ {
		if _, err := r.Write(line); err != nil {
			t.Fatalf("書けません: %v", err)
		}
	}

	if _, err := os.Stat(p + ".3"); err == nil {
		t.Error("控えが maxBackups(2) を超えて .3 まで残っています。**上限が効いていません**")
	}
	for _, n := range []int{1, 2} {
		if _, err := os.Stat(fmt.Sprintf("%s.%d", p, n)); err != nil {
			t.Errorf("控え .%d がありません: %v", n, err)
		}
	}
}

// 再起動しても、既存ファイルのサイズを引き継ぐこと。
//
// **0 から数え直すと、頻繁に再起動する端末では上限が一度も効きません** ——
// まさに監視したい症状の端末が、いちばん取りこぼされます。
func TestResumesSizeFromExistingFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "agent.log")

	// 上限すれすれまで書かれた既存ファイルを用意します。
	if err := os.WriteFile(p, []byte(strings.Repeat("z", 1024*1024-10)), 0o640); err != nil {
		t.Fatalf("準備できません: %v", err)
	}

	r, err := NewRotatingFile(p, 1, 2)
	if err != nil {
		t.Fatalf("開けません: %v", err)
	}
	defer r.Close()

	if _, err := r.Write([]byte(strings.Repeat("w", 100))); err != nil {
		t.Fatalf("書けません: %v", err)
	}
	if _, err := os.Stat(p + ".1"); err != nil {
		t.Errorf("既存サイズを引き継いでいません —— 回るべきところで回っていません: %v", err)
	}
}

// 0 や負値は「無制限」ではなく既定値に落ちること。
//
// 「0 = 無制限」と解釈すると、**設定を書き損じた端末が静かに元の無限増加へ
// 戻ります。** 直したはずの不具合が、設定ミス 1 つで再発します。
func TestZeroConfigFallsBackToDefaultsNotUnlimited(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "agent.log")

	r, err := NewRotatingFile(p, 0, 0)
	if err != nil {
		t.Fatalf("開けません: %v", err)
	}
	defer r.Close()

	if r.maxSize != int64(DefaultMaxSizeMB)*1024*1024 {
		t.Errorf("maxSize=%d。0 が無制限として扱われています", r.maxSize)
	}
	if r.maxBackups != DefaultMaxBackups {
		t.Errorf("maxBackups=%d。0 が無制限として扱われています", r.maxBackups)
	}
}
