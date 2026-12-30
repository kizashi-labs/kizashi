package installbinary

import (
	"fmt"
	"strings"
)

// CandidateUnits は探すサービス。先頭ほど優先する。
//
// Linux（systemd の unit）:
//   - edr-watchdog: サーバのインストーラ（#1359 以降）と install.sh の形
//   - edr-agent:    #1359 より前のサーバのインストーラ（ウォッチドッグなし）。
//     RHEL の検証端末はこれで入っていた
//
// Windows（SCM のサービス）:
//   - EDRWatchdog:  install.ps1・MSI・Install-EDRAgent.ps1・サーバのインストーラ
//   - EDRAgent:     install-agent.ps1 と、旧版のサーバのインストーラ
//     （エージェントを直接登録していた）
//
// 配置は経路ごとに 3 通りある（C:\ProgramData\EDRAgent、C:\Program Files\EDRAgent、
// C:\Program Files\EDR Agent。docs/ops/Windowsインストーラ系統の棚卸し.md）ので、
// パスは決め打ちせずサービスの起動コマンドから読む。
//
// macOS（launchd のラベル。plist は /Library/LaunchDaemons/<ラベル>.plist）:
//   - com.edrplatform.agent:   サーバのインストーラ・.pkg・リポジトリの plist
//     （いずれもウォッチドッグを起動する）
//   - com.kizashi.edr:       deploy/install/install.sh
//   - com.kizashi.edr-agent: 旧版のサーバのインストーラ（エージェントを直接起動。
//     今のインストーラは見つけると外して消す）
func CandidateUnits(goos string) []string {
	switch goos {
	case "windows":
		return []string{"EDRWatchdog", "EDRAgent"}
	case "darwin":
		return []string{"com.edrplatform.agent", "com.kizashi.edr", "com.kizashi.edr-agent"}
	}
	return []string{"edr-watchdog", "edr-agent"}
}

// UnitInfo はサービス 1 つの姿（systemd の unit、または Windows のサービス）。
type UnitInfo struct {
	Name   string
	Loaded bool
	Active bool
	// Argv は ExecStart の argv。
	Argv []string
}

// ParseShow は `systemctl show NAME -p LoadState -p ActiveState -p ExecStart`
// の出力を読む。
//
// ExecStart は次の形で出る:
//
//	ExecStart={ path=/opt/edr-agent/edr-watchdog ; argv[]=/opt/edr-agent/edr-watchdog --agent … ; ignore_errors=no ; … }
func ParseShow(name, out string) UnitInfo {
	u := UnitInfo{Name: name}
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "LoadState":
			u.Loaded = v == "loaded"
		case "ActiveState":
			u.Active = v == "active" || v == "activating" || v == "reloading"
		case "ExecStart":
			if u.Argv == nil {
				u.Argv = execArgv(v)
			}
		}
	}
	return u
}

func execArgv(v string) []string {
	_, rest, ok := strings.Cut(v, "argv[]=")
	if !ok {
		return nil
	}
	if i := strings.Index(rest, " ;"); i >= 0 {
		rest = rest[:i]
	}
	return strings.Fields(rest)
}

// flagValue は argv から --name / -name の値を拾う（"--name v" と "--name=v" の両方）。
func flagValue(argv []string, name string) string {
	for i, a := range argv {
		for _, p := range []string{"--" + name, "-" + name} {
			if a == p && i+1 < len(argv) {
				return argv[i+1]
			}
			if strings.HasPrefix(a, p+"=") {
				return strings.TrimPrefix(a, p+"=")
			}
		}
	}
	return ""
}

// defaults は起動コマンドにフラグが無いときに使われる値。flag の既定値と
// 同じでなければ、フラグを書いていない端末で別の場所を見ることになる。
type defaults struct {
	// cmd/watchdog の defaultAgentBin / defaultConfigFile
	watchdogAgent, watchdogConfig string
	// cmd/agent の defaultConfigPath
	agentConfig string
}

func defaultsFor(goos string) defaults {
	if goos == "windows" {
		return defaults{
			watchdogAgent:  `C:\ProgramData\EDRAgent\edr-agent.exe`,
			watchdogConfig: `C:\ProgramData\EDRAgent\agent.toml`,
			agentConfig:    `C:\ProgramData\EDRAgent\config\config.toml`,
		}
	}
	return defaults{
		watchdogAgent:  "/usr/local/bin/edr-agent",
		watchdogConfig: "/etc/edr/agent.toml",
		agentConfig:    "/etc/edr-agent/config.toml",
	}
}

// Paths は unit が起動する実体と、それに渡す設定ファイル。
//
// **推測しない。起動コマンドから写す。** 端末によって /usr/local/bin + /etc/edr
// （install.sh）と /opt/edr-agent + /etc/edr-agent（サーバのインストーラ）が
// 混在しており（Windows は 3 通り）、違う方の agent.sha256 を書いても警報は止まらない。
func (u UnitInfo) Paths(goos string) (target, configPath string, ok bool) {
	if len(u.Argv) == 0 {
		return "", "", false
	}
	d := defaultsFor(goos)
	if strings.Contains(strings.ToLower(baseName(u.Argv[0])), "watchdog") {
		target = flagValue(u.Argv, "agent")
		if target == "" {
			target = d.watchdogAgent
		}
		configPath = flagValue(u.Argv, "config")
		if configPath == "" {
			configPath = d.watchdogConfig
		}
		return target, configPath, true
	}
	target = u.Argv[0]
	configPath = flagValue(u.Argv, "config")
	if configPath == "" {
		configPath = d.agentConfig
	}
	return target, configPath, true
}

func baseName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// Choose は読み込まれている unit から、止めて起こす unit と入れ替え先・設定を決める。
//
// 動いている unit を優先する。同じ実体を指す unit が複数あれば全部を止める
// （#1286 の前後で edr-agent と edr-watchdog が両方残っている端末がある）。
// **違う実体を指す unit が並ぶときは選ばない** —— 取り違えると、動いていない方を
// 入れ替えて「直った」と報告することになる。
func Choose(units []UnitInfo, goos string) (names []string, target, configPath string, err error) {
	var loaded, active []UnitInfo
	for _, u := range units {
		if !u.Loaded {
			continue
		}
		loaded = append(loaded, u)
		if u.Active {
			active = append(active, u)
		}
	}
	pool := active
	if len(pool) == 0 {
		pool = loaded
	}
	if len(pool) == 0 {
		return nil, "", "", fmt.Errorf("エージェントのサービスが見つかりません（%v を探しました）。--service で指定してください",
			unitNames(units))
	}
	for _, u := range pool {
		t, c, ok := u.Paths(goos)
		if !ok {
			return nil, "", "", fmt.Errorf("サービス %s の ExecStart を読めません。--target と --config を指定してください", u.Name)
		}
		if target == "" {
			target, configPath = t, c
		} else if !samePath(t, target, goos) || !samePath(c, configPath, goos) {
			return nil, "", "", fmt.Errorf("サービス %v が別々の実体を起動しています（%s / %s）。--service で 1 つに絞ってください",
				unitNames(pool), target, t)
		}
		names = append(names, u.Name)
	}
	return names, target, configPath, nil
}

func unitNames(us []UnitInfo) []string {
	out := make([]string, 0, len(us))
	for _, u := range us {
		out = append(out, u.Name)
	}
	return out
}

// samePath は 2 つのパスが同じ場所を指すかを、文字列として比べる。
// Windows は大文字小文字を区別しない（サービスごとに書き方が揺れる）。
func samePath(a, b, goos string) bool {
	if goos == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}
