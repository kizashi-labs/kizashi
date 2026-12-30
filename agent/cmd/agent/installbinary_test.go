package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/edr-platform/agent/internal/installbinary"
	"github.com/edr-platform/agent/internal/updater"
)

func TestParseInstallBinaryArgs(t *testing.T) {
	const d = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	// 手順書の形: 実体を先に、フラグを後に。
	o, err := parseInstallBinaryArgs([]string{"/tmp/edr-agent", "--expect-sha256", d, "--service", "edr-agent"}, io.Discard)
	if err != nil {
		t.Fatalf("err=%v", err)
	}
	if o.source != "/tmp/edr-agent" || o.expect != d || o.services != "edr-agent" {
		t.Errorf("o=%+v", o)
	}
	// フラグが先でもよい。
	o, err = parseInstallBinaryArgs([]string{"--manifest", "/tmp/release.json", "/tmp/edr-agent"}, io.Discard)
	if err != nil {
		t.Fatalf("err=%v", err)
	}
	if o.source != "/tmp/edr-agent" || o.manifestSig != "/tmp/release.json.sig" {
		t.Errorf("o=%+v", o)
	}

	for name, args := range map[string][]string{
		"照合する値が無い": {"/tmp/edr-agent"},
		"実体が無い":    {"--expect-sha256", d},
		"余分な引数":    {"/tmp/edr-agent", "--expect-sha256", d, "/tmp/other"},
	} {
		if _, err := parseInstallBinaryArgs(args, io.Discard); err == nil {
			t.Errorf("%s: 受け付けました: %v", name, args)
		}
	}
}

func TestDigestFromManifest(t *testing.T) {
	const want = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	m := &updater.ReleaseManifest{Version: "1.4.21", Artifacts: []updater.ReleaseArtifact{
		// 同じダイジェストでも、ウォッチドッグや別 OS として載っているものは通さない。
		{Filename: "edr-watchdog-linux-amd64", Binary: "watchdog", Platform: "linux", Arch: "amd64", SHA256: "sha256:" + want},
		{Filename: "edr-agent-windows-amd64.exe", Binary: "agent", Platform: "windows", Arch: "amd64", SHA256: "sha256:" + want},
		{Filename: "edr-agent-linux-arm64", Binary: "agent", Platform: "linux", Arch: "arm64", SHA256: "sha256:" + want},
	}}
	if _, err := digestFromManifest(m, want, "linux", "amd64"); err == nil {
		t.Fatal("linux/amd64 のエージェントとして載っていないのに通しました")
	}
	m.Artifacts = append(m.Artifacts, updater.ReleaseArtifact{
		Filename: "edr-agent-linux-amd64-ebpf", Binary: "agent", Platform: "linux", Arch: "amd64", Variant: "ebpf",
		SHA256: "sha256:" + strings.ToUpper(want)})
	a, err := digestFromManifest(m, want, "linux", "amd64")
	if err != nil {
		t.Fatalf("err=%v", err)
	}
	if a.Filename != "edr-agent-linux-amd64-ebpf" {
		t.Errorf("Filename=%s", a.Filename)
	}
	if _, err := digestFromManifest(m, strings.Repeat("c", 64), "linux", "amd64"); err == nil {
		t.Error("載っていないダイジェストを通しました")
	}
}

// unit から読んだ入れ替え先・dataDir が Plan に入ること。
// **dataDir は ExecStart の --config から決まる** —— 違う方の agent.sha256 を
// 書いても警報は止まらない。
func TestResolveInstallPlanReadsTheUnit(t *testing.T) {
	shows := map[string]string{
		"edr-watchdog": "LoadState=not-found\nActiveState=inactive\nExecStart=\n",
		"edr-agent": "LoadState=loaded\nActiveState=active\nExecStart={ path=/opt/edr-agent/edr-agent ; " +
			"argv[]=/opt/edr-agent/edr-agent --config /etc/edr-agent/config.toml ; ignore_errors=no }\n",
	}
	sys := &installBinarySystem{show: func(n string) (installbinary.UnitInfo, error) {
		return installbinary.ParseShow(n, shows[n]), nil
	}}
	p, err := resolveInstallPlan(installBinaryOpts{source: "/tmp/new", expect: "x"}, sys, "linux")
	if err != nil {
		t.Fatalf("err=%v", err)
	}
	if p.Target != "/opt/edr-agent/edr-agent" || p.DataDir != filepath.Clean("/etc/edr-agent") ||
		strings.Join(p.Units, ",") != "edr-agent" || p.Source != "/tmp/new" {
		t.Errorf("plan=%+v", p)
	}

	// 明示した --target / --config が勝つ。
	p, err = resolveInstallPlan(installBinaryOpts{source: "/tmp/new", target: "/x/edr-agent", configPath: "/y/agent.toml"}, sys, "linux")
	if err != nil {
		t.Fatalf("err=%v", err)
	}
	if p.Target != "/x/edr-agent" || p.DataDir != filepath.Clean("/y") {
		t.Errorf("plan=%+v", p)
	}
}

// main が install-binary を、サービス起動・設定読み込みより前に分けていること。
// 後ろに置くと、入れ替えのために走らせたコマンドが監視を始めてしまう。
func TestMainDispatchesInstallBinaryFirst(t *testing.T) {
	b, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	main := src[strings.Index(src, "func main() {"):]
	dispatch := strings.Index(main, `os.Args[1] == "install-binary"`)
	if dispatch < 0 {
		t.Fatal("main が install-binary を分けていません")
	}
	for _, later := range []string{"flag.Parse()", "startWindowsServiceIfNeeded(", "config.NewManager("} {
		if i := strings.Index(main, later); i >= 0 && i < dispatch {
			t.Errorf("%s が install-binary の分岐より前にあります", later)
		}
	}
}

func TestExplicitDACL(t *testing.T) {
	for _, tc := range []struct {
		name, in, want string
		protected      bool
		wantErr        string
	}{
		{
			name: "保護された DACL はそのまま",
			in:   "D:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)",
			want: "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)", protected: true,
		},
		{
			name: "継承した ACE は落とす（明示的な ACE に化けさせない）",
			in:   "D:AI(A;;FA;;;S-1-5-80-1)(A;ID;FA;;;SY)(A;OICIID;FA;;;BA)(A;ID;0x1200a9;;;BU)",
			want: "D:(A;;FA;;;S-1-5-80-1)",
		},
		{
			name: "明示的な ACE が無ければ空の DACL（継承分はディレクトリから受け取る）",
			in:   "D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)",
			want: "D:",
		},
		{
			name: "条件付き ACE の中の括弧で切れない",
			in:   "D:P(XA;;FX;;;WD;(@User.Dept == \"x\"))(A;ID;FA;;;SY)",
			want: "D:P(XA;;FX;;;WD;(@User.Dept == \"x\"))", protected: true,
		},
		{
			name: "DACL の後ろは読まない",
			in:   "O:BAD:P(A;;FA;;;SY)S:(AU;SA;FA;;;WD)",
			want: "D:P(A;;FA;;;SY)", protected: true,
		},
		{name: "NULL DACL は写さない", in: "D:NO_ACCESS_CONTROL", wantErr: "NULL"},
		{name: "DACL が無い", in: "O:BA", wantErr: "DACL"},
		{name: "括弧が閉じていない", in: "D:P(A;;FA;;;SY", wantErr: "括弧"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, protected, err := explicitDACL(tc.in)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err=%v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want || protected != tc.protected {
				t.Errorf("explicitDACL(%q) = %q, %v, %v; want %q, %v", tc.in, got, protected, err, tc.want, tc.protected)
			}
		})
	}
}

// このコマンド自身が入れ替え先として走っているなら、止める前に断る
// （Windows では走っている実行ファイルの上に rename できない）。
func TestRefuseSameFile(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "edr-agent.exe")
	b := filepath.Join(dir, "edr-agent-new.exe")
	for _, p := range []string{a, b} {
		if err := os.WriteFile(p, []byte(p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := refuseSameFile(a, a); err == nil || !strings.Contains(err.Error(), "そのものから実行") {
		t.Errorf("同じ実体を通しました: %v", err)
	}
	if err := refuseSameFile(b, a); err != nil {
		t.Errorf("別の実体を断りました: %v", err)
	}
}

// main が知らない引数を、サービスとしての起動・ログ設定・設定の読み込みより
// 前に拒むこと（internal/cliargs）。後ろに置くと、拒む前にエージェントとして
// 動き始める —— 2026-10-05 に 1.4.24 で起きたのがそれ。
func TestMainRejectsStrayArgumentsBeforeStarting(t *testing.T) {
	b, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	main := src[strings.Index(src, "func main() {"):]
	parse := strings.Index(main, "flag.Parse()")
	reject := strings.Index(main, `cliargs.Reject("edr-agent", flag.Args()`)
	if parse < 0 || reject < 0 || reject < parse {
		t.Fatal("main が flag.Parse の後で cliargs.Reject を呼んでいません")
	}
	for _, later := range []string{"startWindowsServiceIfNeeded(", "slog.SetDefault(", "config.NewManager(", "runEnrollment("} {
		if i := strings.Index(main, later); i >= 0 && i < reject {
			t.Errorf("%s が cliargs.Reject より前にあります", later)
		}
	}
	// install-binary は flag.Parse より前に分けているので、Reject に渡る残りには来ない。
	if !strings.Contains(main[reject:reject+80], `"install-binary"`) {
		t.Error("知っているサブコマンドとして install-binary を案内していません")
	}
}
