package config

import (
	"path/filepath"
	"runtime"
)

// DataDir returns the directory the agent keeps its state in, derived from the
// path of its config file.
//
// **この規則が 2 箇所で別々に書かれていたため、食い違っていました。**
//
//	agent    filepath.Dir(configPath)   → C:\ProgramData\EDRAgent  /  /etc/edr
//	watchdog filepath.Dir(agentBin)     → …\EDRAgent\bin           /  /usr/local/bin
//
// updater は前者に `.update-pending` と `edr-agent.new` を書き、watchdog は
// 後者を見に行きます。install.ps1 / install.sh のどちらの配置でも 2 つは
// 一致しないので、**正しくインストールされた端末では、更新の適用が一度も
// 完結できませんでした。** 例外は「全部を 1 つのディレクトリに置いた古い配置」
// だけで、そこだけ偶然かみ合っていました。
//
// 書き手と読み手が別ファイルで同じ規則を再実装する限り、いつでも再発します。
// **規則はここ 1 つに置き、両方がこれを呼びます。**
func DataDir(configPath string) string {
	return filepath.Dir(configPath)
}

// DefaultLogFile returns the agent's log file when the config does not name one.
//
// **これが無い間、`[logging]` に `file` を書き損じた端末はどこにも書きませんでした。**
// `defaultConfig()` は `Level` / `MaxSizeMB` / `MaxBackups` に既定値を持つのに
// `File` だけ空で、`cmd/agent/main.go` は `cfg.Logging.File != ""` のときしか
// ファイルロガーを組みません。つまりエージェントのログは stdout にしか無く、
// **ウォッチドッグが子の stdout を捕捉している間だけ**残ります。
//
// 実測 (2026-09-24, 検証端末 WIN-ENDPOINT-01): サーバが配るインストーラ
// (`server/internal/api/handlers/installer_handler.go`) で入れた端末に
// `agent.log` が存在せず、全ログが `agent-stderr.log` に入っていました。
// 2026-09-16 にはその `agent-stderr.log` が 0 バイトで、**その時点で
// エージェントのログは 1 行もどこにも残っていませんでした** (#1191)。
// 経路が 1 本しか無い状態を、設定の書き損じ 1 つで作れていたということです。
//
// # 置き場所
//
//	Windows  {設定ファイルのディレクトリ}\logs\agent.log
//	その他    /var/log/edr/agent.log
//
// OS で分かれているのは、**インストーラが用意するディレクトリがそこだから**です。
// Windows は 3 系統とも `<InstallDir>\logs`（install.ps1 / MSI / サーバが配る版）。
// UNIX 系は `/var/log/edr` を作って所有権を渡します（deploy/install/install.sh、
// agent/deploy/linux/install.sh、packaging/nfpm/scripts/postinstall.sh、
// packaging/macos/scripts/postinstall）。設定は `/etc/edr` にあるので、ここで
// `{dataDir}/logs` を使うと **誰も用意していない `/etc/edr/logs` を指します**
// —— 非 root で動く .deb/.rpm の配置では書けません。
//
// # UNIX には配置がもう 1 系統あります（ここは既定値を使いません）
//
// サーバが配るスクリプト（server/internal/api/handlers/installer_linux_script.go）、
// deploy/scripts/install-agent.sh、Ansible は `/var/log/edr-agent` を作ります
// （agent/deploy/linux/edr-agent-ebpf.service の `ReadWritePaths` もここを開けます）。
// この系統の設定は `--enroll`（cmd/agent/enrollcmd.go の writeEnrolledConfig）が書き、
// **`file` を明示する**ので、ここの既定値には落ちません。
//
// **この関数が決めるのは「`file` が書かれていないとき」の置き場所だけです。**
// 設定を生成する側が明示する値まで 1 つにまとめているわけではありません。
// enroll 側をこの関数に寄せると、その系統のインストーラが作って案内している
// `/var/log/edr-agent` からログが離れ、上の unit のようにそこしか書けない構成では
// 開けなくなります。2 系統を 1 つにするなら、インストーラ側と一緒に動かすこと。
//
// **watchdog もこの関数を呼びます** (`cmd/watchdog/logfile.go`)。ここを
// 別々に決めると agent と watchdog のログが別のディレクトリに散ります ——
// DataDir がまさにそれで壊れました（上の記述）。
// `logfile_default_test.go` が 2 つの一致を検査しています。
func DefaultLogFile(configPath string) string {
	if runtime.GOOS == "windows" {
		return filepath.Join(DataDir(configPath), "logs", "agent.log")
	}
	return "/var/log/edr/agent.log"
}

// DefaultQuarantineDir returns where the agent keeps quarantined files and its
// offline event spool when the config does not name a place.
//
// **これが無い間、`[quarantine]` 節を持たない設定の端末は、退避先も隔離先も
// ファイルシステム直下になっていました。** `cmd/agent/main.go` は
// `cfg.Quarantine.Dir + "/buffer"` と素朴に連結するので、空文字なら `/buffer`
// です。隔離側も同じ値を受け取ります（`NewLinuxFileQuarantine` ほか）。
//
// 設定を書く側で言うと、`[quarantine]` を**書かない**経路がこれだけあります:
//
//	MSI              cmd/agent/writeconfig.go の雛形（wxs が -write-config を実行）
//	.deb / .rpm      packaging/nfpm/agent.toml.sample
//	macOS pkg        同じ雛形
//
// 書く側は `deploy/install/install.sh` と `agent/deploy/linux/install.sh` だけ
// です。**つまりパッケージで入れた端末だけが該当します。** 雛形のコメントは
// 「install.sh が書くものと同じなので区別がつかない」と言っていましたが、
// `[quarantine]` の有無で区別がつきます（それを留める検査もありませんでした）。
//
// 症状は OS で分かれます:
//
//	.deb / .rpm   edr-watchdog.service は ProtectSystem=strict・User=edr なので
//	              `/buffer` を作れず、**エージェントが起動時に os.Exit(1)**
//	MSI           C:\buffer ができる。ACL は C:\ から継承される
//	macOS pkg     /buffer ができる
//
// # 置き場所
//
//	Windows  {設定ファイルのディレクトリ}\quarantine
//	その他    /var/quarantine/edr
//
// **UNIX 側は、出荷している unit の両方で書ける唯一の場所だから**ここです。
//
//	edr-agent-ebpf.service   ProtectSystem=full   RW: /var/log/edr-agent /var/lib/edr-agent /var/quarantine
//	edr-watchdog.service     ProtectSystem=strict RW: /etc/edr /var/log/edr /var/run /var/quarantine/edr
//
// `{dataDir}/quarantine` は `/etc/edr/quarantine` になり、`ProtectSystem=full`
// が `/etc` を読み取り専用にするので**使えません**。`/var/lib/edr/quarantine`
// （deploy/install/install.sh が作る場所）も、watchdog の unit では書けません。
//
// Windows が `{dataDir}` 基準なのは、インストーラ 3 系統とも
// `C:\ProgramData\EDRAgent\quarantine` を作るからです（install.ps1 /
// Install-EDRAgent.ps1 / MSI の QUARANTINEFOLDER）。DefaultLogFile と同じ理由です。
func DefaultQuarantineDir(configPath string) string {
	if runtime.GOOS == "windows" {
		return filepath.Join(DataDir(configPath), "quarantine")
	}
	return "/var/quarantine/edr"
}
