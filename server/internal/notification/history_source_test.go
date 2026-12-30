package notification

import (
	"os"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// readStoreSource は store 側の実装を読みます。**列の並びは SQL と Scan の
// 2 か所に分かれており、型では守られません。**
func readStoreSource(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../store/notification_history.go")
	if err != nil {
		t.Fatalf("store 側を読めません: %v", err)
	}
	return srcscan.Code(b)
}

func between(s, from, to string) string {
	i := strings.Index(s, from)
	if i < 0 {
		return ""
	}
	j := strings.Index(s[i:], to)
	if j < 0 {
		return s[i:]
	}
	return s[i : i+j]
}
