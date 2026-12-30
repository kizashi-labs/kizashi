package installbinary

import (
	"strings"
	"testing"
)

// systemctl show の実際の出力の形（RHEL 9, systemd 252）。
func show(load, active, execStart string) string {
	return "LoadState=" + load + "\nActiveState=" + active + "\nExecStart=" + execStart + "\n"
}

const (
	watchdogExec = "{ path=/opt/edr-agent/edr-watchdog ; argv[]=/opt/edr-agent/edr-watchdog --agent /opt/edr-agent/edr-agent " +
		"--config /etc/edr-agent/config.toml --pidfile /var/run/edr-watchdog.pid ; ignore_errors=no ; " +
		"start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"
	// #1359 より前のサーバのインストーラ（ウォッチドッグなし）。RHEL の検証端末の形。
	agentOnlyExec = "{ path=/opt/edr-agent/edr-agent ; argv[]=/opt/edr-agent/edr-agent --config /etc/edr-agent/config.toml ; " +
		"ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"
	// install.sh の形（フラグなし＝ウォッチドッグの既定値）。
	bareWatchdogExec = "{ path=/usr/local/bin/edr-watchdog ; argv[]=/usr/local/bin/edr-watchdog ; ignore_errors=no }"
)

func TestChoose(t *testing.T) {
	for _, tc := range []struct {
		name       string
		units      []UnitInfo
		wantUnits  []string
		wantTarget string
		wantConfig string
		wantErr    string
	}{
		{
			name: "ウォッチドッグの下（#1359 以降のインストーラ）",
			units: []UnitInfo{
				ParseShow("edr-watchdog", show("loaded", "active", watchdogExec)),
				ParseShow("edr-agent", show("not-found", "inactive", "")),
			},
			wantUnits: []string{"edr-watchdog"}, wantTarget: "/opt/edr-agent/edr-agent", wantConfig: "/etc/edr-agent/config.toml",
		},
		{
			name: "エージェント単体（RHEL の検証端末）",
			units: []UnitInfo{
				ParseShow("edr-watchdog", show("not-found", "inactive", "")),
				ParseShow("edr-agent", show("loaded", "active", agentOnlyExec)),
			},
			wantUnits: []string{"edr-agent"}, wantTarget: "/opt/edr-agent/edr-agent", wantConfig: "/etc/edr-agent/config.toml",
		},
		{
			name: "フラグなしのウォッチドッグは既定値（install.sh）",
			units: []UnitInfo{
				ParseShow("edr-watchdog", show("loaded", "active", bareWatchdogExec)),
			},
			wantUnits: []string{"edr-watchdog"}, wantTarget: "/usr/local/bin/edr-agent", wantConfig: "/etc/edr/agent.toml",
		},
		{
			name: "止まっている端末でも、読み込まれていれば選ぶ",
			units: []UnitInfo{
				ParseShow("edr-watchdog", show("loaded", "failed", watchdogExec)),
			},
			wantUnits: []string{"edr-watchdog"}, wantTarget: "/opt/edr-agent/edr-agent", wantConfig: "/etc/edr-agent/config.toml",
		},
		{
			name: "動いている方を選び、止まっている古い unit は触らない",
			units: []UnitInfo{
				ParseShow("edr-watchdog", show("loaded", "active", watchdogExec)),
				ParseShow("edr-agent", show("loaded", "inactive", bareWatchdogExec)),
			},
			wantUnits: []string{"edr-watchdog"}, wantTarget: "/opt/edr-agent/edr-agent", wantConfig: "/etc/edr-agent/config.toml",
		},
		{
			name: "同じ実体を起動する unit が 2 つ動いていれば両方止める",
			units: []UnitInfo{
				ParseShow("edr-watchdog", show("loaded", "active", watchdogExec)),
				ParseShow("edr-agent", show("loaded", "active", agentOnlyExec)),
			},
			wantUnits: []string{"edr-watchdog", "edr-agent"}, wantTarget: "/opt/edr-agent/edr-agent", wantConfig: "/etc/edr-agent/config.toml",
		},
		{
			name: "別々の実体を起動する unit が並ぶなら選ばない",
			units: []UnitInfo{
				ParseShow("edr-watchdog", show("loaded", "active", bareWatchdogExec)),
				ParseShow("edr-agent", show("loaded", "active", agentOnlyExec)),
			},
			wantErr: "別々の実体",
		},
		{
			name: "どこにも無い",
			units: []UnitInfo{
				ParseShow("edr-watchdog", show("not-found", "inactive", "")),
				ParseShow("edr-agent", show("not-found", "inactive", "")),
			},
			wantErr: "見つかりません",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			units, target, cfg, err := Choose(tc.units, "linux")
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err=%v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("err=%v", err)
			}
			if strings.Join(units, ",") != strings.Join(tc.wantUnits, ",") || target != tc.wantTarget || cfg != tc.wantConfig {
				t.Errorf("got (%v, %s, %s), want (%v, %s, %s)", units, target, cfg, tc.wantUnits, tc.wantTarget, tc.wantConfig)
			}
		})
	}
}

func TestFlagValueForms(t *testing.T) {
	argv := []string{"/x/edr-watchdog", "-agent=/a/edr-agent", "--config", "/c/config.toml"}
	if got := flagValue(argv, "agent"); got != "/a/edr-agent" {
		t.Errorf("agent=%q", got)
	}
	if got := flagValue(argv, "config"); got != "/c/config.toml" {
		t.Errorf("config=%q", got)
	}
	if got := flagValue(argv, "pidfile"); got != "" {
		t.Errorf("pidfile=%q", got)
	}
}

// Windows: サービスの起動コマンド（sc qc の BINARY_PATH_NAME を分けたもの）から読む。
// 配置は経路ごとに 3 通りある（docs/ops/Windowsインストーラ系統の棚卸し.md）。
func TestChooseWindows(t *testing.T) {
	win := func(name string, active bool, argv ...string) UnitInfo {
		return UnitInfo{Name: name, Loaded: true, Active: active, Argv: argv}
	}
	for _, tc := range []struct {
		name       string
		units      []UnitInfo
		wantUnits  []string
		wantTarget string
		wantConfig string
		wantErr    string
	}{
		{
			name: "install.ps1 / MSI（ウォッチドッグ、bin の下）",
			units: []UnitInfo{
				win("EDRWatchdog", true, `C:\ProgramData\EDRAgent\bin\edr-watchdog.exe`,
					"--agent", `C:\ProgramData\EDRAgent\bin\edr-agent.exe`, "--config", `C:\ProgramData\EDRAgent\agent.toml`),
				{Name: "EDRAgent"},
			},
			wantUnits: []string{"EDRWatchdog"}, wantTarget: `C:\ProgramData\EDRAgent\bin\edr-agent.exe`,
			wantConfig: `C:\ProgramData\EDRAgent\agent.toml`,
		},
		{
			name: "サーバのインストーラ（空白を含む置き場）",
			units: []UnitInfo{
				win("EDRWatchdog", true, `C:\Program Files\EDR Agent\edr-watchdog.exe`,
					"--agent", `C:\Program Files\EDR Agent\edr-agent.exe`, "--config", `C:\Program Files\EDR Agent\config.toml`,
					"--pidfile", `C:\Program Files\EDR Agent\edr-watchdog.pid`),
			},
			wantUnits: []string{"EDRWatchdog"}, wantTarget: `C:\Program Files\EDR Agent\edr-agent.exe`,
			wantConfig: `C:\Program Files\EDR Agent\config.toml`,
		},
		{
			name: "旧構成（EDRAgent がエージェントを直接起動）",
			units: []UnitInfo{
				{Name: "EDRWatchdog"},
				win("EDRAgent", true, `C:\ProgramData\EDRAgent\bin\edr-agent.exe`, "--config", `C:\ProgramData\EDRAgent\config\config.toml`),
			},
			wantUnits: []string{"EDRAgent"}, wantTarget: `C:\ProgramData\EDRAgent\bin\edr-agent.exe`,
			wantConfig: `C:\ProgramData\EDRAgent\config\config.toml`,
		},
		{
			name:      "フラグなしのウォッチドッグは Windows の既定値",
			units:     []UnitInfo{win("EDRWatchdog", true, `C:\ProgramData\EDRAgent\edr-watchdog.exe`)},
			wantUnits: []string{"EDRWatchdog"}, wantTarget: `C:\ProgramData\EDRAgent\edr-agent.exe`,
			wantConfig: `C:\ProgramData\EDRAgent\agent.toml`,
		},
		{
			name: "大文字小文字だけ違う同じパスは同じ実体",
			units: []UnitInfo{
				win("EDRWatchdog", true, `C:\ProgramData\EDRAgent\EDR-WATCHDOG.EXE`,
					"--agent", `C:\ProgramData\EDRAgent\bin\edr-agent.exe`, "--config", `C:\ProgramData\EDRAgent\agent.toml`),
				win("EDRAgent", true, `c:\programdata\edragent\bin\EDR-AGENT.exe`, "--config", `C:\ProgramData\EDRAgent\Agent.toml`),
			},
			wantUnits: []string{"EDRWatchdog", "EDRAgent"}, wantTarget: `C:\ProgramData\EDRAgent\bin\edr-agent.exe`,
			wantConfig: `C:\ProgramData\EDRAgent\agent.toml`,
		},
		{
			name: "別々の実体なら選ばない",
			units: []UnitInfo{
				win("EDRWatchdog", true, `C:\ProgramData\EDRAgent\bin\edr-watchdog.exe`,
					"--agent", `C:\ProgramData\EDRAgent\bin\edr-agent.exe`, "--config", `C:\ProgramData\EDRAgent\agent.toml`),
				win("EDRAgent", true, `C:\Program Files\EDR Agent\edr-agent.exe`, "--config", `C:\Program Files\EDR Agent\config.toml`),
			},
			wantErr: "別々の実体",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			units, target, cfg, err := Choose(tc.units, "windows")
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err=%v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("err=%v", err)
			}
			if strings.Join(units, ",") != strings.Join(tc.wantUnits, ",") || target != tc.wantTarget || cfg != tc.wantConfig {
				t.Errorf("got (%v, %s, %s), want (%v, %s, %s)", units, target, cfg, tc.wantUnits, tc.wantTarget, tc.wantConfig)
			}
		})
	}
	if got := strings.Join(CandidateUnits("windows"), ","); got != "EDRWatchdog,EDRAgent" {
		t.Errorf("CandidateUnits(windows) = %s", got)
	}
}
