package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/agent/internal/config"
)

// 設定が指すログの隣に置くこと。
//
// **運用者がログの場所を変えたら watchdog も一緒に動く**のが自然で、
// install.ps1 の案内 (<InstallDir>\logs\watchdog.log) とも一致します。
func TestLogGoesNextToTheAgentLog(t *testing.T) {
	root := t.TempDir()
	logs := filepath.Join(root, "logs")
	cfg := filepath.Join(root, "agent.toml")
	if err := os.WriteFile(cfg, []byte("[logging]\nfile = "+quote(filepath.Join(logs, "agent.log"))+"\n"), 0o644); err != nil {
		t.Fatalf("準備できません: %v", err)
	}

	if got := watchdogLogDir(cfg); got != logs {
		t.Errorf("ログの置き場所が agent と揃っていません: %q, want %q", got, logs)
	}
}

// 設定が読めない・logging.file が無い場合でも、ログを捨てないこと。
//
// **設定が壊れている端末は、いちばんログが欲しい端末です。** ここで agent と
// 同じ検証を通そうとすると、そういう端末でだけ watchdog も黙ります。
func TestFallsBackWhenConfigUnreadable(t *testing.T) {
	root := t.TempDir()
	cfg := filepath.Join(root, "agent.toml")
	if err := os.WriteFile(cfg, []byte("this is not valid toml ==="), 0o644); err != nil {
		t.Fatalf("準備できません: %v", err)
	}

	// **作成の可否で答えが分かれるので、両方を固定して見ます。** 本物の
	// MkdirAll のままだと、root でだけ `/var/log/edr` を作れて期待が外れ、
	// 非 root の CI では緑・root では赤、になっていました。

	// 既定の置き場を作れるなら、agent と同じ既定（config.DefaultLogFile の隣）。
	stubMkdir(t, nil)
	if got, want := watchdogLogDir(cfg), filepath.Dir(config.DefaultLogFile(cfg)); got != want {
		t.Errorf("設定が読めないとき、agent の既定と別の場所を選んでいます: %q, want %q", got, want)
	}

	// 作れないなら設定の隣へ落ちる。**ここで空を返すとログを捨てます。**
	stubMkdir(t, os.ErrPermission)
	got := watchdogLogDir(cfg)
	if got == "" {
		t.Fatal("設定が読めないだけでログを捨てています")
	}
	if !strings.HasPrefix(got, root) {
		t.Errorf("想定外の置き場所です: %q", got)
	}
}

// install.ps1 が案内するファイル名と一致すること。
//
// 片方だけ変えても、どちらのファイルも単体では正しく見えます。
func TestLogNameMatchesInstaller(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "install", "install.ps1"))
	if err != nil {
		t.Skipf("install.ps1 を読めません: %v", err)
	}
	if !strings.Contains(string(b), WatchdogLogName) {
		t.Errorf("install.ps1 が %q を案内していません。"+
			"**案内されたパスに何も無い状態が、ずっと続いていました**", WatchdogLogName)
	}
}

func quote(s string) string {
	return "'" + strings.ReplaceAll(s, `\`, `\`) + "'"
}

// macOS の .pkg が launchd に渡す stdout の先が、プロセスが自分で開いて回転させる
// ファイルと重ならず、回転されないファイルでもないこと（/dev/null であること）。
//
// **launchd は StandardOutPath を自分の fd で開き続けます。** そこへエージェントが
// 自前の RotatingFile で書くと、2 つのプロセスのログが 1 本に混ざり、回転で
// 改名・削除されたファイルへ launchd が書き続けます（削除後も容量を食い続ける）。
// 既定のログを `/var/log/edr/agent.log` にした #1266 で、この plist の
// StandardOutPath がちょうどそのパスでした。
func TestPkgPlistStdoutDoesNotShareARotatedLog(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "packaging", "macos", "com.edrplatform.agent.plist"))
	if err != nil {
		t.Fatalf("plist を読めません: %v", err)
	}
	m := regexp.MustCompile(`<key>StandardOutPath</key>\s*<string>([^<]+)</string>`).FindStringSubmatch(string(b))
	if m == nil {
		t.Fatal("plist に StandardOutPath がありません（検査の前提が崩れています）")
	}
	got := strings.TrimSpace(m[1])
	// **捨てる以外の行き先は、どれも回転されないまま伸びます。** watchdog は
	// 全行を stdout と自分の watchdog.log の両方に書くので（logfile.go の
	// BestEffort）、ここにファイルを置くと watchdog.log の回転されない写しになり、
	// launchd が fd を持ち続けるので newsyslog でも回せません。
	if got != "/dev/null" {
		t.Errorf("launchd の stdout が %s です。/dev/null 以外は、watchdog.log の"+
			"**回転されない写しとして上限なく伸びます**", got)
	}
	// darwin の既定（Windows 以外は OS に依らず同じ値）と、watchdog が自分で書くファイル。
	for _, rotated := range []string{
		config.DefaultLogFile("/etc/edr/agent.toml"),
		filepath.Join(filepath.Dir(config.DefaultLogFile("/etc/edr/agent.toml")), WatchdogLogName),
	} {
		if filepath.ToSlash(got) == filepath.ToSlash(rotated) {
			t.Errorf("launchd の stdout %s は、プロセスが自分で回転させるファイルです。"+
				"**2 つの書き手が 1 本に混ざり、回転後も launchd は古い fd に書き続けます**", got)
		}
	}
}

// .pkg の postinstall が「読み込めなかったら見よ」と案内するログが、plist の
// StandardErrorPath と同じであること。
//
// **案内先が違うと、困っている運用者を存在しないファイルへ送ります。** 以前は
// `/var/log/edr-agent-error.log`（別の plist の値）を案内していました。
func TestPkgPostinstallPointsAtThePlistStderr(t *testing.T) {
	root := filepath.Join("..", "..", "..", "packaging", "macos")
	plist, err := os.ReadFile(filepath.Join(root, "com.edrplatform.agent.plist"))
	if err != nil {
		t.Fatalf("plist を読めません: %v", err)
	}
	m := regexp.MustCompile(`<key>StandardErrorPath</key>\s*<string>([^<]+)</string>`).FindStringSubmatch(string(plist))
	if m == nil {
		t.Fatal("plist に StandardErrorPath がありません（検査の前提が崩れています）")
	}
	script, err := os.ReadFile(filepath.Join(root, "scripts", "postinstall"))
	if err != nil {
		t.Fatalf("postinstall を読めません: %v", err)
	}
	want := strings.TrimSpace(m[1])
	if !strings.Contains(string(script), "check "+want) {
		t.Errorf("postinstall が案内するログが plist の StandardErrorPath (%s) ではありません", want)
	}
}

// deploy/install/install.sh が systemd / launchd に渡す stdout の先が、
// プロセスが自分で開いて回転させるファイルと重ならないこと。
//
// .pkg の plist（上の検査）と同じ形が install.sh にもありました。ユニットの
// StandardOutput=append: と plist の StandardOutPath が、ウォッチドッグ自身が
// RotatingFile で書く watchdog.log を指していて、ウォッチドッグは毎行を stdout
// にも書くので各行が 2 回入り、回転後はサービス管理側が改名されたファイルへ
// 書き続けていました。
func TestInstallShStdoutDoesNotShareARotatedLog(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "deploy", "install", "install.sh"))
	if err != nil {
		t.Fatalf("install.sh を読めません: %v", err)
	}
	src := string(b)

	// install.sh の LOG_DIR と、その下でプロセスが自分で回転させるファイル。
	// LOG_DIR は agent.toml の [logging] file のディレクトリでもあるので、
	// ウォッチドッグの watchdog.log もここに置かれます（watchdogLogDir）。
	m := regexp.MustCompile(`(?m)^LOG_DIR="([^"]+)"`).FindStringSubmatch(src)
	if m == nil {
		t.Fatal("install.sh に LOG_DIR がありません（検査の前提が崩れています）")
	}
	rotated := map[string]bool{}
	for _, name := range []string{WatchdogLogName, "agent.log"} {
		rotated["${LOG_DIR}/"+name] = true
		rotated[m[1]+"/"+name] = true
	}

	var found int
	for _, re := range []*regexp.Regexp{
		regexp.MustCompile(`(?m)^Standard(?:Output|Error)=(?:append:|file:|truncate:)?(\S+)`),
		regexp.MustCompile(`<key>Standard(?:Out|Error)Path</key>\s*<string>([^<]+)</string>`),
	} {
		for _, mm := range re.FindAllStringSubmatch(src, -1) {
			found++
			if got := strings.TrimSpace(mm[1]); rotated[got] {
				t.Errorf("install.sh がサービスの stdout を %s に向けています。"+
					"**プロセスが自分で回転させるファイルなので、各行が 2 回入り、回転後も古い fd に書き続けます**", got)
			}
		}
	}
	// systemd 2 行（Output / Error）と launchd 2 キー。0 件なら検査が何も見ていない。
	if found < 4 {
		t.Fatalf("stdout / stderr の指定が %d 件しか見つかりません（検査の前提が崩れています）", found)
	}
}
