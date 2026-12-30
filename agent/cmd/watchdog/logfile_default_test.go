package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/edr-platform/agent/internal/config"
)

// `logging.file` を書いていない設定で、agent と watchdog が同じ `logs\` を選ぶこと。
//
// **2 つは別々の式でここを決めています。** watchdog は `watchdogLogDir` の
// フォールバック、agent は `config.DefaultLogFile`。片方だけ直すと、どちらも
// 単体では自然に見えたまま、ログが 2 つのディレクトリに散ります —— 実際
// データディレクトリの規則がそれで食い違い、更新が一度も完結しませんでした
// (`internal/config/datadir.go` の記述)。
//
// 散ると実害が出ます。2026-09-24 の検証端末では `agent.log` が存在せず、
// エージェントのログはウォッチドッグが捕捉した `agent-stderr.log` にしか
// ありませんでした。**運用者が読むのは 1 つのディレクトリです。**
func TestAgentAndWatchdogAgreeOnTheDefaultLogDir(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.toml")
	// file を書かない設定。これが 2026-09-24 に実機で見つかった形です。
	body := "[agent]\nid = \"agent-001\"\n\n[logging]\nlevel = \"info\"\n"
	if err := os.WriteFile(cfgPath, []byte(body), 0o644); err != nil {
		t.Fatalf("準備できません: %v", err)
	}

	// **`watchdogLogDir` そのものを見ます。** 規則を包んだだけの関数同士を
	// 比べると同じ式どうしの比較になり、`watchdogLogDir` を元の
	// `{dataDir}/logs` に戻しても緑のままでした（#1266 のレビューで変異により確認）。
	// 作成の可否は差し替え、root でも非 root でも同じ答えになるようにします。
	stubMkdir(t, nil)
	agentDir := filepath.Dir(config.DefaultLogFile(cfgPath))
	watchdogDir := watchdogLogDir(cfgPath)

	if agentDir != watchdogDir {
		t.Errorf("既定のログ置き場が食い違っています:\n"+
			"  agent    %s\n"+
			"  watchdog %s\n"+
			"**規則を 2 箇所で決めています。** 片方を直しても、もう片方は"+
			"正しく見えたまま残ります", agentDir, watchdogDir)
	}
}

// stubMkdir は watchdogLogDir が使う作成関数を差し替えます。err が nil なら
// 何も作らずに「作れた」と答えます（検査がホストに /var/log/edr を作らないように）。
func stubMkdir(t *testing.T, err error) {
	t.Helper()
	prev := mkdirLogDir
	mkdirLogDir = func(string, os.FileMode) error { return err }
	t.Cleanup(func() { mkdirLogDir = prev })
}
