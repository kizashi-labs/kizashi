package main

import (
	"path/filepath"
	"testing"

	"github.com/edr-platform/agent/internal/config"
)

// `-write-config` が書いた設定を読み直して、ログの置き場所が決まっていること。
//
// **往復で見ます。** テンプレートの文字列を grep するだけだと、`%q` の埋め込みを
// 間違えても気づけません。ここで見たいのは「この経路で入った端末は、自分のログを
// 持つか」の 1 点です。
//
// **この検査は `Load` の既定値には依存しません。** テンプレートが `file` を明示して
// いるので、`applyLogFileDefault` を無効にしても通ります。既定値の側は
// internal/config の TestLoad_MissingLogFile_GetsDefault が受け持っています。
//
// 持たない端末が実在しました（2026-09-24, 検証端末 WIN-ENDPOINT-01）。設定の
// `[logging]` に `file` が無く、エージェントはファイルロガーを組まず、ログは
// ウォッチドッグが捕捉した stdout にしか残っていませんでした。その 1 本も
// 2026-09-16 には 0 バイトでした (#1191)。
func TestWriteConfig_ProducesAConfigThatLogsToAFile(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.toml")

	if rc := runWriteConfig(cfgPath, writeConfigOpts{ServerURL: "https://edr.example.com", IngestionTLS: "0"}); rc != 0 {
		t.Fatalf("runWriteConfig = %d, want 0", rc)
	}

	m := config.NewManager(cfgPath)
	if err := m.Load(); err != nil {
		t.Fatalf("書いた設定を読み直せません: %v", err)
	}

	got := m.Get().Logging.File
	if got == "" {
		t.Fatal("生成された設定でログの置き場所が決まっていません。\n" +
			"  **この状態の端末にエージェントのログは残りません**" +
			"（stdout だけ。ウォッチドッグが捕捉している間のみ）")
	}
	if want := config.DefaultLogFile(cfgPath); got != want {
		t.Errorf("logging.file = %q, want %q\n"+
			"  テンプレートと既定値が別の場所を指しています。"+
			"運用者が読むディレクトリは 1 つです", got, want)
	}

	// **絶対パスであること。** 相対パスだと書き先がサービスの作業ディレクトリ
	// 次第になり、「どこかに書いている」状態になります。
	if !filepath.IsAbs(got) {
		t.Errorf("logging.file = %q は絶対パスではありません", got)
	}
}
