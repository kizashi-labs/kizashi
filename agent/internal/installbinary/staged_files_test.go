package installbinary

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// サーバのインストーラが入れ直しのときに捨てるもの（#1359）。
//
// 手での入れ替えとインストーラは「実体を入れ替えたら、置かれたままの更新を
// 片付ける」を別々に実装している（片方は bash、片方は Go）。**名前が片方にだけ
// 増えると、もう片方の経路で同じ事故が起きる。** ここで突き合わせる。
const (
	linuxInstallerPath   = "../../../server/internal/api/handlers/installer_linux_script.go"
	windowsInstallerPath = "../../../server/internal/api/handlers/installer_handler.go"
)

// place_binaries の中で "$CONFIG_DIR/<name>" を rm している名前。
func linuxInstallerRemoves(t *testing.T) map[string]bool {
	t.Helper()
	b, err := os.ReadFile(linuxInstallerPath)
	if err != nil {
		t.Fatalf("サーバのインストーラを読めません: %v", err)
	}
	src := string(b)
	start := strings.Index(src, "place_binaries() {")
	if start < 0 {
		t.Fatal("installer_linux_script.go に place_binaries が見つかりません。片付けの場所が変わったならこの検査も追随させてください")
	}
	end := strings.Index(src[start:], "\n}\n")
	if end < 0 {
		t.Fatal("place_binaries の終わりが見つかりません")
	}
	body := src[start : start+end]
	names := map[string]bool{}
	for _, m := range regexp.MustCompile(`"\$CONFIG_DIR/([^"]+)"`).FindAllStringSubmatch(body, -1) {
		names[m[1]] = true
	}
	return names
}

func TestStagedUpdateFilesMatchTheLinuxInstaller(t *testing.T) {
	removed := linuxInstallerRemoves(t)
	if !removed["agent.sha256"] {
		t.Fatalf("インストーラの片付けを読み違えています（agent.sha256 が見えない）: %v", removed)
	}
	for _, name := range StagedUpdateFiles("linux") {
		if !removed[name] {
			t.Errorf("%s を install-binary は退避するが、サーバのインストーラは捨てていません。"+
				"どちらかが古い: %v", name, removed)
		}
	}
	// 逆向き: インストーラが捨てるエージェント側の印を、こちらが見落としていないか。
	// ウォッチドッグの印（名前に watchdog を含む）はここでは扱わない（StagedUpdateFiles の注記）。
	mine := map[string]bool{"agent.sha256": true}
	for _, n := range StagedUpdateFiles("linux") {
		mine[n] = true
	}
	for name := range removed {
		if !strings.Contains(name, "watchdog") && !mine[name] {
			t.Errorf("サーバのインストーラは %s を捨てているが、install-binary は退避していません", name)
		}
	}
}

func TestStagedUpdateFilesMatchTheWindowsInstaller(t *testing.T) {
	b, err := os.ReadFile(windowsInstallerPath)
	if err != nil {
		t.Fatalf("サーバのインストーラを読めません: %v", err)
	}
	src := string(b)
	for _, name := range StagedUpdateFiles("windows") {
		if !strings.Contains(src, "'"+name+"'") && !strings.Contains(src, `\\`+name+`\"`) {
			t.Errorf("%s が Windows のインストーラに見当たりません", name)
		}
	}
}

// エージェント自身が使う名前とも一致していること（updater の Apply と
// ウォッチドッグの checkAndApplyUpdate）。
func TestStagedUpdateFilesMatchTheUpdater(t *testing.T) {
	for path, want := range map[string][]string{
		"../updater/updater.go":      {`".update-pending"`, `".update-attempts"`, `"edr-agent.new"`, `"edr-agent.new.exe"`},
		"../../cmd/watchdog/main.go": {`".update-pending"`, `"edr-agent.new"`},
	} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s を読めません: %v", path, err)
		}
		for _, w := range want {
			if !strings.Contains(string(b), w) {
				t.Errorf("%s に %s がありません。名前が変わったなら StagedUpdateFiles も直してください", path, w)
			}
		}
	}
	all := strings.Join(append(StagedUpdateFiles("linux"), StagedUpdateFiles("windows")...), " ")
	for _, w := range []string{".update-pending", ".update-attempts", "edr-agent.new", "edr-agent.new.exe"} {
		if !strings.Contains(" "+all+" ", " "+w+" ") {
			t.Errorf("StagedUpdateFiles に %s がありません", w)
		}
	}
}
