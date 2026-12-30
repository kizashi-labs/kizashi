package collector

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestHashOpenFileNeverReturnsAPartialHash(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	abc := FileHashes{
		MD5:    "900150983cd24fb0d6963f7d28e17f72",
		SHA1:   "a9993e364706816aba3e25717850c26c9cd0d89d",
		SHA256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
	}
	for _, tc := range []struct {
		name  string
		path  string
		limit int64
		want  FileHashes
		err   error
	}{
		{"上限ちょうど", p, 3, abc, nil},
		{"上限より小さい", p, 100, abc, nil},
		{"上限を超える", p, 2, FileHashes{}, ErrHashTooLarge},
		{"大きさで断らない", p, HashWholeFile, abc, nil},
		{"ディレクトリ", filepath.Dir(p), 100, FileHashes{}, ErrHashNotFile},
		{"読み終わらないデバイス", os.DevNull, HashWholeFile, FileHashes{}, ErrHashNotFile},
	} {
		f, err := os.Open(tc.path)
		if err != nil {
			t.Fatal(err)
		}
		got, err := HashOpenFile(f, tc.limit)
		f.Close()
		if got != tc.want || !errors.Is(err, tc.err) {
			t.Errorf("%s: %+v, %v, want %+v, %v", tc.name, got, err, tc.want, tc.err)
		}
	}
}
