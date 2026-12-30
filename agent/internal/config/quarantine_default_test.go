package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/edr-platform/agent/internal/config"
)

// **設定が `[quarantine]` を言わないとき、退避先がファイルシステム直下に
// ならないこと。**
//
// `cmd/agent/main.go` は `cfg.Quarantine.Dir + "/buffer"` と素朴に連結するので、
// 空文字なら `/buffer` です。隔離側も同じ値を受け取ります。
//
// 実測 (2026-10-07): `[quarantine]` を書かない経路が 3 つありました ——
// MSI（wxs が -write-config を実行）、.deb/.rpm（同梱の agent.toml.sample）、
// macOS pkg（同じ雛形）。**パッケージで入れた端末だけが該当します。**
func TestEmptyQuarantineDirNeverLandsAtTheFilesystemRoot(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.toml")
	// **`[quarantine]` を書かない**設定。これがパッケージの配る形。
	body := `[agent]
id = "x"
hostname = "h"

[server]
url = "https://example.test"
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("設定を書けません: %v", err)
	}

	m := config.NewManager(path)
	if err := m.Load(); err != nil {
		t.Fatalf("読めません: %v", err)
	}
	got := m.Get().Quarantine.Dir

	if got == "" {
		t.Fatal("quarantine.dir が空のままです。**main.go の連結で `/buffer` になります**")
	}
	// 連結後の形で見ます。Dir だけで見ると、`/` を返す実装でも通ります。
	bufDir := got + "/buffer"
	if bufDir == "/buffer" || strings.HasPrefix(bufDir, "//") {
		t.Fatalf("退避先が直下です: %q", bufDir)
	}
	if c := strings.Count(strings.Trim(filepath.ToSlash(got), "/"), "/"); c < 1 {
		t.Fatalf("quarantine.dir %q が浅すぎます。ルート直下の 1 階層です", got)
	}
}

// 明示された値はそのまま使うこと。
//
// 既定値で埋める側だけを縛ると、**常に既定値で上書きする実装**でも緑に
// なります —— 運用者が選んだ置き場所を黙って無視する形です。
func TestExplicitQuarantineDirIsKept(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.toml")
	const want = "/srv/edr/quarantine"
	body := `[agent]
id = "x"

[server]
url = "https://example.test"

[quarantine]
dir = "/srv/edr/quarantine"
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("設定を書けません: %v", err)
	}
	m := config.NewManager(path)
	if err := m.Load(); err != nil {
		t.Fatalf("読めません: %v", err)
	}
	if got := m.Get().Quarantine.Dir; got != want {
		t.Fatalf("明示した値が保たれていません: got %q want %q", got, want)
	}
}

// **`[fim]` を書かない設定でも、ファイル完全性監視が有効であること。**
//
// `cmd/agent/main.go` は `cfg.FIM.Enabled || os.Getenv("FIM_ENABLED") == "true"`
// で判断します。`defaultConfig()` に FIM の既定値が無かったため、`[fim]` 節を
// 持たない設定では **false** になっていました。`FIM_ENABLED` を設定する配布物は
// 0 件です（実測 2026-10-07）。つまり MSI・.deb/.rpm・macOS pkg で入れた端末は、
// **EDR の中核機能の 1 つが黙って止まった状態**でした。
//
// Response には既定値があったので、同じ欠落でも自動対処は効いていました ——
// **節が無いこと自体ではなく、既定値の有無が分かれ目**です。
func TestFIMIsOnWhenTheConfigDoesNotMentionIt(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.toml")
	body := `[agent]
id = "x"

[server]
url = "https://example.test"
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("設定を書けません: %v", err)
	}
	m := config.NewManager(path)
	if err := m.Load(); err != nil {
		t.Fatalf("読めません: %v", err)
	}
	c := m.Get()
	if !c.FIM.Enabled {
		t.Fatal("[fim] を書かない設定で FIM が無効です。**パッケージで入れた端末がこの形です**")
	}
	if c.FIM.IntervalSec <= 0 {
		t.Fatalf("FIM の周期が %d です。collector 側が 60 秒に直しますが、"+
			"設定を読んだ人には分かりません", c.FIM.IntervalSec)
	}
	// 収集の既定は元からあった。**一緒に壊れていないことも見ます。**
	if c.Collection.MaxEventsPerSecond <= 0 {
		t.Fatal("max_events_per_second の既定が消えました")
	}
}
