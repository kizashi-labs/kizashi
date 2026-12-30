//go:build windows

package windows

import (
	"os"
	"strings"
	"testing"
	"time"
)

// 自分自身の実体と開始時刻を同じハンドルから引けること。開始時刻は今より前で、
// 実体はフルパス（LoaderCandidate が受ける形）。
func TestPidImageAndStartSelf(t *testing.T) {
	img, started, err := pidImageAndStart(uint32(os.Getpid()))
	if err != nil {
		t.Fatalf("pidImageAndStart(self): %v", err)
	}
	if !strings.ContainsAny(img, `\/`) || !strings.HasSuffix(strings.ToLower(img), ".exe") {
		t.Errorf("実体がフルパスではありません: %q", img)
	}
	if started.IsZero() || started.After(time.Now()) || time.Since(started) > 24*time.Hour {
		t.Errorf("開始時刻がおかしい: %v", started)
	}
	if _, _, err := pidImageAndStart(0x7FFFFFFC); err == nil {
		t.Error("存在しない PID でエラーになりません")
	}
}
