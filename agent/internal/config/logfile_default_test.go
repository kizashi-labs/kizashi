package config

import (
	"path/filepath"
	"runtime"
	"testing"
)

// `logging.file` を書かなかった設定で、エージェントが何を選ぶか。
//
// **この検査が無い間、答えは「何も選ばない」でした。** `defaultConfig()` は
// `Level` / `MaxSizeMB` / `MaxBackups` を既定値で埋めるのに `File` だけ空のまま
// で、`cmd/agent/main.go` は空ならファイルロガーを組みません。設定ファイルは
// 正しく見え、起動も成功し、例外も出ません —— **ログだけがどこにも残りません。**
//
// 実測 (2026-09-24, 検証端末 WIN-ENDPOINT-01): サーバが配るインストーラで
// 入れた端末に `agent.log` が無く、全ログがウォッチドッグの捕捉した
// `agent-stderr.log` にだけありました。2026-09-16 にはその 1 本も 0 バイトで、
// **エージェントのログは 1 行もどこにも残っていませんでした** (#1191)。

const logFileTestBase = `
[agent]
id = "agent-001"

[server]
url = "https://edr.example.com"
`

func loadWith(t *testing.T, body string) *Config {
	t.Helper()
	dir := t.TempDir()
	path := writeTOML(t, dir, logFileTestBase+body)
	m := NewManager(path)
	if err := m.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	return m.Get()
}

// キーが無いとき: 既定の置き場所を埋めること。**空のままにしないこと。**
func TestLoad_MissingLogFile_GetsDefault(t *testing.T) {
	dir := t.TempDir()
	path := writeTOML(t, dir, logFileTestBase+"\n[logging]\nlevel = \"info\"\n")

	m := NewManager(path)
	if err := m.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}

	got := m.Get().Logging.File
	// **空でないことを先に言います。** 下の比較だけだと、DefaultLogFile が
	// 空を返すよう壊れたときに両辺が揃って緑になります。
	if got == "" {
		t.Fatalf("logging.file が空のままです（設定 %s）。\n"+
			"  この状態のエージェントは自分のログを 1 つも持ちません。"+
			"残るのはウォッチドッグが子の stdout を捕捉している間だけです", path)
	}
	if !filepath.IsAbs(got) {
		t.Errorf("logging.file = %q は絶対パスではありません", got)
	}
	if want := DefaultLogFile(path); got != want {
		t.Errorf("logging.file = %q, want %q", got, want)
	}
}

// `[logging]` ごと無い設定でも同じこと。**節の有無で挙動が変わってはいけません。**
func TestLoad_NoLoggingSection_GetsDefault(t *testing.T) {
	cfg := loadWith(t, "")
	if cfg.Logging.File == "" {
		t.Error("[logging] 節が無い設定で logging.file が空のままです")
	}
}

// **明示的に切った端末の挙動は変えないこと。**
//
// 「書いていない」を埋めるのは書き損じの救済であって、`file = ""` と書いた
// 運用者の選択を覆すことではありません。TOML にキーが在るかどうかは
// MetaData でしか分からないので、`toml.Unmarshal` に戻すとこの検査が落ちます。
func TestLoad_ExplicitEmptyLogFile_IsRespected(t *testing.T) {
	cfg := loadWith(t, "\n[logging]\nfile = \"\"\n")
	if cfg.Logging.File != "" {
		t.Errorf("明示的な file = \"\" を %q で上書きしました。"+
			"意図して無効にした端末の挙動を変えてはいけません", cfg.Logging.File)
	}
}

// 書いてあるものはそのまま。
func TestLoad_ExplicitLogFile_IsKept(t *testing.T) {
	want := "/var/log/edr/agent.log"
	cfg := loadWith(t, "\n[logging]\nfile = \""+want+"\"\n")
	if cfg.Logging.File != want {
		t.Errorf("logging.file = %q, want %q", cfg.Logging.File, want)
	}
}

// 既定値の規則そのもの。
//
//	Windows  {設定ファイルのディレクトリ}\logs\agent.log
//	その他    /var/log/edr/agent.log
//
// **UNIX 系で `{dataDir}/logs` にしてはいけません。** 設定は `/etc/edr` にあり、
// インストーラが作って所有権を渡すのは `/var/log/edr` です。`/etc/edr/logs` は
// 誰も用意しておらず、非 root で動く .deb/.rpm の配置では書けません。
//
// **ここは watchdog の `watchdogPreferredLogDir` と同じ規則です。** 別々に決めると
// agent と watchdog のログが別のディレクトリに散ります —— DataDir がまさに
// それで壊れました（datadir.go の記述を参照）。
func TestDefaultLogFile_FollowsTheInstallerLayout(t *testing.T) {
	// 設定ファイルの位置は、その OS のインストーラが実際に置く場所を使います。
	// **`/etc/...` を Windows で評価すると `\etc\...` になり、ドライブが無いので
	// 絶対パスになりません** —— 規則ではなく検査の書き方の問題で赤くなります。
	cfgPath := filepath.Join(string(filepath.Separator)+"etc", "edr", "agent.toml")
	want := "/var/log/edr/agent.log"
	if runtime.GOOS == "windows" {
		cfgPath = filepath.Join("C:\\", "ProgramData", "EDRAgent", "agent.toml")
		want = filepath.Join("C:\\", "ProgramData", "EDRAgent", "logs", "agent.log")
	}
	got := DefaultLogFile(cfgPath)
	if got != want {
		t.Errorf("DefaultLogFile(%q) = %q, want %q", cfgPath, got, want)
	}
	if !filepath.IsAbs(got) {
		t.Errorf("DefaultLogFile=%q は絶対パスではありません。"+
			"作業ディレクトリ依存の書き先はサービス実行で行方不明になります", got)
	}
}
