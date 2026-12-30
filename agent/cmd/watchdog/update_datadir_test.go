package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/edr-platform/agent/internal/config"
)

// 実インストールの配置を再現します。バイナリと設定は別ディレクトリです。
//
//	install.ps1  bin\edr-agent.exe        + agent.toml   （bin は 1 段下）
//	install.sh   /usr/local/bin/edr-agent + /etc/edr/agent.toml
//
// **どちらの配置でも、バイナリのディレクトリと設定のディレクトリは一致しません。**
func layout(t *testing.T) (binDir, cfgDir, agentBin, configFile string) {
	t.Helper()
	root := t.TempDir()
	binDir = filepath.Join(root, "bin")
	cfgDir = root
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("準備できません: %v", err)
	}
	agentBin = filepath.Join(binDir, "edr-agent")
	configFile = filepath.Join(cfgDir, "agent.toml")
	if err := os.WriteFile(agentBin, []byte("OLD-BINARY"), 0o755); err != nil {
		t.Fatalf("準備できません: %v", err)
	}
	if err := os.WriteFile(configFile, []byte("# agent config\n"), 0o644); err != nil {
		t.Fatalf("準備できません: %v", err)
	}
	return
}

// updater が書いた場所を watchdog が見つけること。
//
// **これが本体の不具合でした。** updater は設定ファイルのディレクトリへ
// `.update-pending` を書き、watchdog はバイナリのディレクトリを見ていたので、
// 正しくインストールされた端末では更新が一度も適用されませんでした。
// 偶然かみ合っていたのは「全部を 1 つのディレクトリに置いた古い配置」だけです。
func TestSwapFindsMarkerWhereUpdaterWroteIt(t *testing.T) {
	binDir, _, agentBin, configFile := layout(t)

	// updater と同じ場所・同じ形で置きます。
	dataDir := config.DataDir(configFile)
	if dataDir == binDir {
		t.Fatalf("この検査は bin と設定が別ディレクトリであることが前提です: %s", dataDir)
	}
	newBin := filepath.Join(dataDir, "edr-agent.new")
	if err := os.WriteFile(newBin, []byte("NEW-BINARY"), 0o755); err != nil {
		t.Fatalf("準備できません: %v", err)
	}
	m, _ := json.Marshal(updateMarker{Version: "1.4.0", NewBinary: newBin})
	if err := os.WriteFile(filepath.Join(dataDir, ".update-pending"), m, 0o644); err != nil {
		t.Fatalf("準備できません: %v", err)
	}

	updated, err := checkAndApplyUpdate(agentBin, dataDir)
	if err != nil {
		t.Fatalf("適用に失敗しました: %v", err)
	}
	if !updated {
		t.Fatal("マーカーがあるのに入れ替えていません。" +
			"**書いた場所と読む場所が食い違うと、更新は静かに適用されません**")
	}
	got, err := os.ReadFile(agentBin)
	if err != nil {
		t.Fatalf("入れ替え後のバイナリを読めません: %v", err)
	}
	if string(got) != "NEW-BINARY" {
		t.Errorf("入れ替わっていません: %q", string(got))
	}
}

// 入れ替えたら、整合性ハッシュも新しい中身に合っていること。
//
// **これを忘れると、更新した端末が次回起動で sev10 を自分で鳴らします。**
// AUTO_ISOLATE_MIN_SEVERITY=9 の環境では、そのまま自動隔離に届きます ——
// 更新直後は、隔離を最も避けたい瞬間です。
func TestSwapRefreshesIntegrityHash(t *testing.T) {
	_, _, agentBin, configFile := layout(t)
	dataDir := config.DataDir(configFile)

	newBin := filepath.Join(dataDir, "edr-agent.new")
	if err := os.WriteFile(newBin, []byte("NEW-BINARY"), 0o755); err != nil {
		t.Fatalf("準備できません: %v", err)
	}
	// 入れ替え前の（古い中身の）ハッシュを保存しておきます。
	if err := os.WriteFile(filepath.Join(dataDir, "agent.sha256"),
		[]byte("0000000000000000000000000000000000000000000000000000000000000000"), 0o640); err != nil {
		t.Fatalf("準備できません: %v", err)
	}
	m, _ := json.Marshal(updateMarker{Version: "1.4.0", NewBinary: newBin})
	if err := os.WriteFile(filepath.Join(dataDir, ".update-pending"), m, 0o644); err != nil {
		t.Fatalf("準備できません: %v", err)
	}

	if _, err := checkAndApplyUpdate(agentBin, dataDir); err != nil {
		t.Fatalf("適用に失敗しました: %v", err)
	}

	stored, err := os.ReadFile(filepath.Join(dataDir, "agent.sha256"))
	if err != nil {
		t.Fatalf("ハッシュを読めません: %v", err)
	}
	got := string(stored)
	if got == "0000000000000000000000000000000000000000000000000000000000000000" {
		t.Fatal("入れ替えたのに整合性ハッシュが古いままです。" +
			"**次回起動で改ざん警報 (sev10) が上がり、自動隔離の閾値に届きます**")
	}
	if len(got) != 64 {
		t.Errorf("ハッシュの形が不正です: %q", got)
	}
}

// ロールバック後も、戻した中身とハッシュが一致すること。
//
// **戻したのに改ざん扱いされると、復旧させたはずの端末が隔離されます。**
func TestRollbackRefreshesIntegrityHash(t *testing.T) {
	_, _, agentBin, configFile := layout(t)
	dataDir := config.DataDir(configFile)

	// 「更新後」の状態を作ります: 現バイナリが新、バックアップが旧。
	if err := os.WriteFile(agentBin, []byte("BROKEN-NEW"), 0o755); err != nil {
		t.Fatalf("準備できません: %v", err)
	}
	if err := os.WriteFile(backupBinPath(agentBin), []byte("OLD-BINARY"), 0o755); err != nil {
		t.Fatalf("準備できません: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "agent.sha256"),
		[]byte("1111111111111111111111111111111111111111111111111111111111111111"), 0o640); err != nil {
		t.Fatalf("準備できません: %v", err)
	}

	rollbackUpdate(agentBin, dataDir)

	got, err := os.ReadFile(agentBin)
	if err != nil {
		t.Fatalf("戻したバイナリを読めません: %v", err)
	}
	if string(got) != "OLD-BINARY" {
		t.Fatalf("ロールバックできていません: %q", string(got))
	}
	stored, err := os.ReadFile(filepath.Join(dataDir, "agent.sha256"))
	if err != nil {
		t.Fatalf("ハッシュを読めません: %v", err)
	}
	if string(stored) == "1111111111111111111111111111111111111111111111111111111111111111" {
		t.Error("ロールバックしたのに整合性ハッシュが更新されていません。" +
			"**復旧させたはずの端末が、改ざん扱いで隔離されます**")
	}
}

// マーカーが無ければ何もしないこと（通常経路を壊していないこと）。
func TestNoMarkerIsANoOp(t *testing.T) {
	_, _, agentBin, configFile := layout(t)
	updated, err := checkAndApplyUpdate(agentBin, config.DataDir(configFile))
	if err != nil {
		t.Fatalf("マーカーが無いのにエラーです: %v", err)
	}
	if updated {
		t.Error("マーカーが無いのに入れ替えたと報告しています")
	}
}
