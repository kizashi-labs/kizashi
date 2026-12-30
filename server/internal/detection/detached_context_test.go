package detection

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// 切り離した仕事に `context.Background()` を渡すと、テナントの名乗りごと捨てる。
// RLS の抜け道は migration 451 / 453 / 454 / 455 で落としてあるので、名乗らない
// 接続の書き込みは 42501 で拒まれる。
//
// 検証環境で実測（2026-09-03）:
//
//	WARN correlation: failed to persist incident
//	  error="new row violates row-level security policy for table \"incidents\""
//
// **インシデントが 1 件も保存されていなかった。** 相関は成立しており
// `correlation: incident created` もログに出る。**画面に出ないだけ**で、
// 検知としては成功したように見える。
//
// このゲートは `alert_pipeline.go` に `context.Background()` が戻ることを止める。
// 切り離すこと自体は正しいので、止めたいのは**名乗らないこと**である
// （detachedSystemContext を使う）。
func TestAlertPipelineDoesNotDetachWithoutClaimingATenant(t *testing.T) {
	const path = "alert_pipeline.go"
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%s を読めません: %v", path, err)
	}

	var offenders []string
	for i, line := range strings.Split(string(b), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") {
			continue // 説明のための引用は対象外
		}
		if strings.Contains(line, "context.Background()") {
			offenders = append(offenders, trimmedLineRef(path, i+1, trimmed))
		}
	}

	if len(offenders) > 0 {
		t.Fatalf("切り離した仕事がテナントを名乗っていません。"+
			"detachedSystemContext() を使ってください:\n  %s",
			strings.Join(offenders, "\n  "))
	}
}

func trimmedLineRef(path string, line int, text string) string {
	if len(text) > 100 {
		text = text[:100] + "…"
	}
	return fmt.Sprintf("%s:%d: %s", path, line, text)
}
