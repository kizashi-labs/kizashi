package envcheck

import (
	"os"
	"path/filepath"
	"testing"
)

// openRepoFile はリポジトリ直下の file を開く。
//
// `.../server/internal/envcheck` から3つ上がリポジトリ直下。
func openRepoFile(t *testing.T, name string) (*os.File, error) {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("作業ディレクトリの取得に失敗: %v", err)
	}
	root := filepath.Clean(filepath.Join(wd, "..", "..", ".."))
	return os.Open(filepath.Join(root, name))
}
