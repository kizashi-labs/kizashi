package installbinary

import (
	"strings"
	"testing"
)

// heredoc は src の中で start を含む行の次から、end だけの行の手前までを返す。
func heredoc(t *testing.T, src, start, end string) string {
	t.Helper()
	i := strings.Index(src, start)
	if i < 0 {
		t.Fatalf("%q が見つかりません。plist の書き方が変わったならこの検査も追随させてください", start)
	}
	body := src[i+len(start):]
	body = body[strings.IndexByte(body, '\n')+1:]
	j := strings.Index(body, "\n"+end+"\n")
	if j < 0 {
		t.Fatalf("%q の終わり %q が見つかりません", start, end)
	}
	return body[:j]
}

// 実際にインストーラが書く plist・出荷している plist から、入れ替え先と設定を読めること。
// **推測しない**: macOS でも配置は /usr/local/bin + /etc/edr と /opt/edr-agent +
// /etc/edr-agent の 2 通りある。
func TestProgramArgumentsFromShippedPlists(t *testing.T) {
	t.Skip("公開版の agent は Windows 専用で、Linux・macOS のファイルを同梱しない")
	server := readFile(t, "../../../server/internal/api/handlers/installer_linux_script.go")
	serverPlist := strings.NewReplacer(
		"$INSTALL_DIR", "/opt/edr-agent", "$WATCHDOG_NAME", "edr-watchdog", "$BINARY_NAME", "edr-agent",
		"$CONFIG_PATH", "/etc/edr-agent/config.toml", "$LOG_DIR", "/var/log/edr-agent",
	).Replace(heredoc(t, server, `cat > "$PLIST" <<EOFPLIST`, "EOFPLIST"))

	install := readFile(t, "../../../deploy/install/install.sh")
	installPlist := strings.NewReplacer(
		"${LAUNCHD_LABEL}", "com.kizashi.edr", "${WATCHDOG_BIN}", "/usr/local/bin/edr-watchdog",
		"${AGENT_BIN}", "/usr/local/bin/edr-agent", "${CONFIG_FILE}", "/etc/edr/agent.toml",
	).Replace(heredoc(t, install, `cat > "$LAUNCHD_PLIST" <<EOF`, "EOF"))

	for _, tc := range []struct {
		name, plist, label, wantTarget, wantConfig string
	}{
		{"サーバのインストーラ", serverPlist, "com.edrplatform.agent", "/opt/edr-agent/edr-agent", "/etc/edr-agent/config.toml"},
		{"install.sh", installPlist, "com.kizashi.edr", "/usr/local/bin/edr-agent", "/etc/edr/agent.toml"},
		{".pkg", readFile(t, "../../../packaging/macos/com.edrplatform.agent.plist"), "com.edrplatform.agent", "/usr/local/bin/edr-agent", "/etc/edr/agent.toml"},
		{"agent/deploy/darwin", readFile(t, "../../deploy/darwin/com.edrplatform.agent.plist"), "com.edrplatform.agent", "/opt/edr-agent/edr-agent", "/etc/edr-agent/config.toml"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			argv, err := ProgramArguments([]byte(tc.plist))
			if err != nil {
				t.Fatalf("読めません: %v", err)
			}
			units, target, cfg, err := Choose([]UnitInfo{{Name: tc.label, Loaded: true, Active: true, Argv: argv}}, "darwin")
			if err != nil {
				t.Fatal(err)
			}
			if target != tc.wantTarget || cfg != tc.wantConfig || units[0] != tc.label {
				t.Errorf("got (%v, %s, %s), want (%s, %s)", units, target, cfg, tc.wantTarget, tc.wantConfig)
			}
		})
	}
}

func TestProgramArgumentsShapes(t *testing.T) {
	const head = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
`
	for _, tc := range []struct {
		name, body string
		want       []string
		wantErr    string
	}{
		{
			name: "Program だけ",
			body: `<dict><key>Label</key><string>x</string><key>Program</key><string>/opt/edr-agent/edr-agent</string></dict>`,
			want: []string{"/opt/edr-agent/edr-agent"},
		},
		{
			name: "入れ子の dict の中の ProgramArguments は読まない",
			body: `<dict>
  <key>KeepAlive</key><dict><key>ProgramArguments</key><array><string>/decoy</string></array></dict>
  <key>ProgramArguments</key><array><string>/usr/local/bin/edr-watchdog</string><string>--agent</string><string>/usr/local/bin/edr-agent</string></array>
</dict>`,
			want: []string{"/usr/local/bin/edr-watchdog", "--agent", "/usr/local/bin/edr-agent"},
		},
		{
			name: "値を持つ別の key の後でも取り違えない",
			body: `<dict><key>ProgramArguments</key><array><string>/a</string></array><key>Program</key><string>/b</string></dict>`,
			want: []string{"/a"},
		},
		{
			// 値の形が違う（dict の中に array）。中の array を起動コマンドと読まない。
			name:    "ProgramArguments の値が dict なら読まない",
			body:    `<dict><key>ProgramArguments</key><dict><key>x</key><array><string>/decoy</string></array></dict></dict>`,
			wantErr: "ありません",
		},
		{name: "バイナリ形式", body: "", wantErr: "バイナリ形式"},
		{name: "どちらも無い", body: `<dict><key>Label</key><string>x</string></dict>`, wantErr: "ありません"},
		{name: "壊れた XML", body: `<dict><key>ProgramArguments</key><array><string>/a</array></dict>`, wantErr: "XML syntax error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := head + tc.body + "\n</plist>\n"
			if tc.name == "バイナリ形式" {
				in = "bplist00\x00\x01"
			}
			got, err := ProgramArguments([]byte(in))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err=%v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || strings.Join(got, " ") != strings.Join(tc.want, " ") {
				t.Errorf("got %v, %v; want %v", got, err, tc.want)
			}
		})
	}
}

// `launchctl print system/<label>` の出力（macOS 14 の実際の形）。
func TestLaunchctlRunning(t *testing.T) {
	running := `system/com.edrplatform.agent = {
	active count = 1
	path = /Library/LaunchDaemons/com.edrplatform.agent.plist
	type = LaunchDaemon
	state = running

	program = /opt/edr-agent/edr-watchdog
	arguments = {
		/opt/edr-agent/edr-watchdog
	}
	pid = 412
	endpoints = {
	}
}`
	if !LaunchctlRunning(running) {
		t.Error("running を読めません")
	}
	notRunning := strings.Replace(running, "state = running", "state = not running", 1)
	if LaunchctlRunning(notRunning) {
		t.Error("not running を running と読みました")
	}
	// 入れ子の state（endpoints の中など）より先に、ジョブの state を読むこと。
	if LaunchctlRunning("system/x = {\n\tstate = waiting\n\tendpoints = {\n\t\tstate = running\n\t}\n}") {
		t.Error("入れ子の state を読みました")
	}
}

func TestCandidateUnitsDarwin(t *testing.T) {
	got := strings.Join(CandidateUnits("darwin"), ",")
	if got != "com.edrplatform.agent,com.kizashi.edr,com.kizashi.edr-agent" {
		t.Errorf("CandidateUnits(darwin) = %s", got)
	}
	// どのインストーラのラベルも候補に入っていること。
	for path, label := range map[string]string{
		"../../../deploy/install/install.sh":                              `LAUNCHD_LABEL="com.kizashi.edr"`,
		"../../../server/internal/api/handlers/installer_linux_script.go": "<string>com.edrplatform.agent</string>",
		"../../../packaging/macos/com.edrplatform.agent.plist":            "<string>com.edrplatform.agent</string>",
	} {
		if !strings.Contains(readFile(t, path), label) {
			t.Errorf("%s に %s がありません。ラベルが変わったなら CandidateUnits も直してください", path, label)
		}
	}
}
