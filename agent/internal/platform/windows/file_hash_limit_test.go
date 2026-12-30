//go:build windows

package windows

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/edr-platform/agent/internal/collector"
)

// 上限を超えたファイルに、先頭だけのハッシュを付けない。
func TestLargeFilesGetNoHashInEvents(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		limit int64
		hash  func(string) collector.FileHashes
	}{
		{"ファイル", collector.MaxFileEventHashSize, windowsHashFile},
	} {
		if err := os.Truncate(p, tc.limit); err != nil {
			t.Fatal(err)
		}
		if tc.hash(p).SHA256 == "" {
			t.Errorf("%s: 上限ちょうどでハッシュが付かない", tc.name)
		}
		if err := os.Truncate(p, tc.limit+1); err != nil {
			t.Fatal(err)
		}
		if got := tc.hash(p); got != (collector.FileHashes{}) {
			t.Errorf("%s: 上限を超えたのにハッシュが付いた: %+v", tc.name, got)
		}
	}
}
