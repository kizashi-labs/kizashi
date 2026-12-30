package commands

import (
	"bytes"
	"strings"
	"testing"
)

// 使い方の表示にトークンを書き出さないこと（2026-12-04、rules publish の誤りで
// ログインのトークンが全文で画面に出た）。
func TestUsageDoesNotPrintTheToken(t *testing.T) {
	const secret = "test-token-must-not-be-printed-0123456789"
	t.Setenv("EDR_TOKEN", secret)

	var buf bytes.Buffer
	rootCmd.SetOut(&buf)
	rootCmd.SetErr(&buf)
	t.Cleanup(func() { rootCmd.SetOut(nil); rootCmd.SetErr(nil) })
	if err := rootCmd.Usage(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), secret) {
		t.Fatalf("**使い方の表示にトークンが出ています**:\n%s", buf.String())
	}
	if !rootCmd.SilenceUsage {
		t.Fatal("誤りのたびに使い方を出す設定に戻っています")
	}
	if got := authToken(); got != secret {
		t.Fatalf("$EDR_TOKEN を読めていません: %q", got)
	}
}
