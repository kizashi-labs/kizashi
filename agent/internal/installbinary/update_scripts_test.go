package installbinary

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// deploy/install/update.sh / update.ps1 も、バイナリを入れ替えるときに
// 置かれたままの更新を退避する。名前の一覧はサーバのインストーラ
// (place_binaries) と同じでなければならない —— どちらも「エージェントと
// ウォッチドッグの両方を入れ替える」経路だから。
const (
	updateShPath  = "../../../deploy/install/update.sh"
	updatePs1Path = "../../../deploy/install/update.ps1"
)

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("%s を読めません: %v", p, err)
	}
	return strings.TrimPrefix(string(b), string(rune(0xFEFF)))
}

// bashArray は NAME=( … ) の中身を返す（複数行に折り返していてよい）。
func bashArray(t *testing.T, src, name string) []string {
	t.Helper()
	m := regexp.MustCompile(`(?s)\n` + name + `=\(([^)]*)\)`).FindStringSubmatch(src)
	if m == nil {
		t.Fatalf("update.sh に %s=( … ) がありません", name)
	}
	return strings.Fields(m[1])
}

// psArray は $Name = @( … ) の中身を返す。
func psArray(t *testing.T, src, name string) []string {
	t.Helper()
	m := regexp.MustCompile(`(?s)\$` + name + `\s*=\s*@\(([^)]*)\)`).FindStringSubmatch(src)
	if m == nil {
		t.Fatalf("update.ps1 に $%s = @( … ) がありません", name)
	}
	var out []string
	for _, q := range regexp.MustCompile(`'([^']+)'`).FindAllStringSubmatch(m[1], -1) {
		out = append(out, q[1])
	}
	return out
}

func sorted(xs []string) string {
	c := append([]string(nil), xs...)
	sort.Strings(c)
	return strings.Join(c, " ")
}

// インストーラが捨てる名前（agent.sha256 は印ではないので除く）。
func installerStaged(t *testing.T, goos string) []string {
	var out []string
	for n := range linuxInstallerRemoves(t) {
		if n == "agent.sha256" {
			continue
		}
		if goos == "windows" && strings.HasSuffix(n, ".new") {
			n += ".exe"
		}
		out = append(out, n)
	}
	return out
}

func TestUpdateScriptsSetAsideTheSameFilesAsTheInstaller(t *testing.T) {
	sh := readFile(t, updateShPath)
	ps := readFile(t, updatePs1Path)

	if got, want := sorted(bashArray(t, sh, "STAGED_UPDATE_FILES")), sorted(installerStaged(t, "linux")); got != want {
		t.Errorf("update.sh の STAGED_UPDATE_FILES = %s\nサーバのインストーラ = %s", got, want)
	}
	if got, want := sorted(psArray(t, ps, "StagedUpdateFiles")), sorted(installerStaged(t, "windows")); got != want {
		t.Errorf("update.ps1 の StagedUpdateFiles = %s\nサーバのインストーラ = %s", got, want)
	}
	// 実体が最新のときに片付けるのは、エージェントの印だけ（install-binary と同じ一覧）。
	if got, want := sorted(bashArray(t, sh, "AGENT_STAGED_FILES")), sorted(StagedUpdateFiles("linux")); got != want {
		t.Errorf("update.sh の AGENT_STAGED_FILES = %s, want %s", got, want)
	}
	if got, want := sorted(psArray(t, ps, "AgentStagedFiles")), sorted(StagedUpdateFiles("windows")); got != want {
		t.Errorf("update.ps1 の AgentStagedFiles = %s, want %s", got, want)
	}
}

// ─── update.sh を実際に流す ───────────────────────────────────────────

var (
	scriptOldAgent    = "OLD-AGENT"
	scriptOldWatchdog = "OLD-WATCHDOG"
	scriptNewAgent    = "NEW-AGENT"
	scriptNewWatchdog = "NEW-WATCHDOG"
	// 置かれたままの更新（中身は何でもよい。退避先で中身が保たれていることを見る）。
	scriptStaged = map[string]string{
		".update-pending":           `{"version":"1.4.20"}`,
		".update-attempts":          `{"version":"x","attempts":3}`,
		"edr-agent.new":             "STAGED-AGENT",
		".watchdog-update-pending":  `{"sha256":"y"}`,
		".watchdog-update-attempts": `{"version":"y","attempts":1}`,
		"edr-watchdog.new":          "STAGED-WATCHDOG",
	}
	agentStagedNames = map[string]bool{".update-pending": true, ".update-attempts": true, "edr-agent.new": true}
)

type shEnv struct {
	root, bin, cfg, stub, log, served string
}

// newShEnv は update.sh を一時ディレクトリの中で動かせる形にする。
//
// /usr/local/bin と /etc/edr を一時ディレクトリに差し替え、curl・systemctl・
// install・id・sleep を偽物にする（root でない CI でも流れるように）。
func newShEnv(t *testing.T, startFails bool) shEnv {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("bash の検査")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash がありません")
	}
	root := t.TempDir()
	e := shEnv{
		root:   root,
		bin:    filepath.Join(root, "usr-local-bin"),
		cfg:    filepath.Join(root, "etc-edr"),
		stub:   filepath.Join(root, "stub"),
		log:    filepath.Join(root, "calls.log"),
		served: filepath.Join(root, "served"),
	}
	for _, d := range []string{e.bin, e.cfg, e.stub, e.served, filepath.Join(root, "tmp")} {
		must(t, os.MkdirAll(d, 0o755))
	}
	must(t, os.WriteFile(filepath.Join(e.bin, "edr-agent"), []byte(scriptOldAgent), 0o755))
	must(t, os.WriteFile(filepath.Join(e.bin, "edr-watchdog"), []byte(scriptOldWatchdog), 0o755))
	must(t, os.WriteFile(filepath.Join(e.cfg, "agent.toml"), []byte("[server]\nurl = \"http://edr.test\"\n"), 0o644))
	must(t, os.WriteFile(filepath.Join(e.cfg, "agent.sha256"), []byte(digest([]byte(scriptOldAgent))), 0o600))
	must(t, os.WriteFile(filepath.Join(e.served, "agent"), []byte(scriptNewAgent), 0o644))
	must(t, os.WriteFile(filepath.Join(e.served, "watchdog"), []byte(scriptNewWatchdog), 0o644))

	src := readFile(t, updateShPath)
	for old, new := range map[string]string{
		`INSTALL_BIN_DIR="/usr/local/bin"`: `INSTALL_BIN_DIR="` + e.bin + `"`,
		`CONFIG_DIR="/etc/edr"`:            `CONFIG_DIR="` + e.cfg + `"`,
		`mktemp -d /tmp/edr-update.XXXXXX`: `mktemp -d ` + root + `/tmp/edr-update.XXXXXX`,
		`date -u '+%Y%m%dT%H%M%SZ'`:        `echo 20261005T123456Z`,
	} {
		if !strings.Contains(src, old) {
			t.Fatalf("update.sh に %q がありません。検査の差し替え先を直してください", old)
		}
		src = strings.ReplaceAll(src, old, new)
	}
	must(t, os.WriteFile(filepath.Join(root, "update.sh"), []byte(src), 0o755))

	isActive := "exit 0"
	if startFails {
		isActive = "exit 3"
	}
	stubs := map[string]string{
		"id":    `echo 0`,
		"sleep": `exit 0`,
		"uname": `case "$1" in -s) echo Linux;; -m) echo x86_64;; *) /usr/bin/env uname "$@";; esac`,
		"install": `# install -o root -m 755 SRC DST
eval "src=\${$(($#-1))}"; eval "dst=\${$#}"; cp "$src" "$dst" && chmod 755 "$dst"`,
		"systemctl": `echo "systemctl $*" >> "` + e.log + `"
case "$1" in is-active) ` + isActive + `;; esac`,
		"curl": `out=""; url=""
while [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift 2;; -*) shift;; *) url="$1"; shift;; esac; done
echo "curl $url" >> "` + e.log + `"
case "$url" in *binary=watchdog*) b=watchdog;; *) b=agent;; esac
case "$url" in
  *checksum*) printf '{"platform":"linux","checksum":"%s"}' "$(sha256sum "` + e.served + `/$b" | cut -d' ' -f1)" > "$out";;
  *) cp "` + e.served + `/$b" "$out";;
esac`,
	}
	for name, body := range stubs {
		must(t, os.WriteFile(filepath.Join(e.stub, name), []byte("#!/usr/bin/env bash\n"+body+"\n"), 0o755))
	}
	return e
}

func (e shEnv) placeStaged(t *testing.T) {
	t.Helper()
	for n, c := range scriptStaged {
		must(t, os.WriteFile(filepath.Join(e.cfg, n), []byte(c), 0o644))
	}
}

func (e shEnv) run(t *testing.T) (string, error) {
	t.Helper()
	cmd := exec.Command("bash", filepath.Join(e.root, "update.sh"))
	cmd.Env = append(os.Environ(), "PATH="+e.stub+string(os.PathListSeparator)+os.Getenv("PATH"), "NO_COLOR=1")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (e shEnv) calls(t *testing.T) string {
	b, _ := os.ReadFile(e.log)
	return string(b)
}

// checkStagedState は、names が dataDir から消えて aside に中身ごと移っていること、
// それ以外が dataDir に残っていることを確かめる。
func checkStagedState(t *testing.T, dataDir, aside string, moved map[string]bool, out string) {
	t.Helper()
	for n, c := range scriptStaged {
		_, inData := os.Stat(filepath.Join(dataDir, n))
		if moved[n] {
			if inData == nil {
				t.Errorf("%s が dataDir に残っています（ウォッチドッグが古い staged 版を据える／更新が止まる）\n%s", n, out)
			}
			if got, err := os.ReadFile(filepath.Join(aside, n)); err != nil || string(got) != c {
				t.Errorf("退避先の %s = %q, %v（消さずに移すこと）", n, got, err)
			}
		} else if inData != nil {
			t.Errorf("%s を動かしてはいけません\n%s", n, out)
		}
	}
}

func TestUpdateShSetsAsideStagedUpdate(t *testing.T) {
	e := newShEnv(t, false)
	e.placeStaged(t)
	out, err := e.run(t)
	if err != nil {
		t.Fatalf("update.sh が失敗しました: %v\n%s", err, out)
	}
	if got := read(t, filepath.Join(e.bin, "edr-agent")); got != scriptNewAgent {
		t.Fatalf("入れ替わっていません: %q\n%s", got, out)
	}
	if got := read(t, filepath.Join(e.cfg, "agent.sha256")); got != digest([]byte(scriptNewAgent)) {
		t.Errorf("agent.sha256 = %q", got)
	}
	all := map[string]bool{}
	for n := range scriptStaged {
		all[n] = true
	}
	checkStagedState(t, e.cfg, filepath.Join(e.cfg, "update-20261005T123456Z"), all, out)
	// 印を移したのは起動より前であること（起動したウォッチドッグが先に読む）。
	if !strings.Contains(out, "Set aside: .update-pending") ||
		strings.Index(out, "Set aside: .update-pending") > strings.Index(out, "Starting service") {
		t.Errorf("起動より前に退避していません:\n%s", out)
	}
}

// 実体が既に最新でも、置かれたままの更新と古い agent.sha256 は直す（10-01 の後始末）。
// ウォッチドッグは入れ替えないので、ウォッチドッグの印には触らない。止めもしない。
func TestUpdateShRepairsLeftoversWhenAlreadyCurrent(t *testing.T) {
	e := newShEnv(t, false)
	must(t, os.WriteFile(filepath.Join(e.bin, "edr-agent"), []byte(scriptNewAgent), 0o755))
	e.placeStaged(t)
	out, err := e.run(t)
	if err != nil {
		t.Fatalf("update.sh が失敗しました: %v\n%s", err, out)
	}
	checkStagedState(t, e.cfg, filepath.Join(e.cfg, "update-20261005T123456Z"), agentStagedNames, out)
	if got := read(t, filepath.Join(e.cfg, "agent.sha256")); got != digest([]byte(scriptNewAgent)) {
		t.Errorf("agent.sha256 が直っていません: %q\n%s", got, out)
	}
	if strings.Contains(e.calls(t), "systemctl stop") {
		t.Errorf("入れ替えないのにサービスを止めました:\n%s", e.calls(t))
	}
}

// 起動に失敗して巻き戻すときは、印も元の場所へ戻す（端末をそっくり元の状態に）。
func TestUpdateShRollbackRestoresStagedUpdate(t *testing.T) {
	e := newShEnv(t, true)
	e.placeStaged(t)
	out, err := e.run(t)
	if err == nil {
		t.Fatalf("起動しないのに成功しました:\n%s", out)
	}
	if got := read(t, filepath.Join(e.bin, "edr-agent")); got != scriptOldAgent {
		t.Errorf("実体が戻っていません: %q", got)
	}
	if got := read(t, filepath.Join(e.cfg, "agent.sha256")); got != digest([]byte(scriptOldAgent)) {
		t.Errorf("agent.sha256 が戻っていません: %q", got)
	}
	checkStagedState(t, e.cfg, "", nil, out)
	for n, c := range scriptStaged {
		if got := read(t, filepath.Join(e.cfg, n)); got != c {
			t.Errorf("%s が元の中身で戻っていません: %q", n, got)
		}
	}
}

// 同じ秒に 2 回流しても、先の回の退避先に混ぜない。
func TestUpdateShDoesNotReuseAnEarlierAsideDir(t *testing.T) {
	e := newShEnv(t, false)
	e.placeStaged(t)
	if out, err := e.run(t); err != nil {
		t.Fatalf("1 回目: %v\n%s", err, out)
	}
	must(t, os.WriteFile(filepath.Join(e.cfg, ".update-pending"), []byte("second"), 0o644))
	out, err := e.run(t)
	if err != nil {
		t.Fatalf("2 回目: %v\n%s", err, out)
	}
	if got := read(t, filepath.Join(e.cfg, "update-20261005T123456Z", ".update-pending")); got != scriptStaged[".update-pending"] {
		t.Errorf("1 回目の退避が上書きされました: %q", got)
	}
	if got := read(t, filepath.Join(e.cfg, "update-20261005T123456Z-2", ".update-pending")); got != "second" {
		t.Errorf("2 回目の退避先 = %q\n%s", got, out)
	}
}

// ─── update.ps1 を pwsh で流す ────────────────────────────────────────

// psHarness は update.ps1 を Linux の pwsh で流すための前置き。Windows 固有の
// コマンドレット（サービス・CIM・管理者判定）とダウンロードを関数で差し替える。
// PowerShell は同名なら関数をコマンドレットより先に引く。
const psHarness = `
param([string]$Root, [string]$Served, [string]$Log, [switch]$StartFails)
$ErrorActionPreference = 'Stop'
$env:TEMP = Join-Path $Root 'tmp'
$script:svcStatus = 'Running'
function Get-Service { param([string]$Name, $ErrorAction) [pscustomobject]@{ Name = $Name; Status = $script:svcStatus } }
function Stop-Service { param([string]$Name, [switch]$Force, $ErrorAction) Add-Content $Log "stop $Name"; $script:svcStatus = 'Stopped' }
function Start-Service { param([string]$Name, $ErrorAction) Add-Content $Log "start $Name"; if (-not $StartFails) { $script:svcStatus = 'Running' } }
function Start-Sleep { param($Seconds) }
# 退避先の名前を決める時刻を固定する（同じ秒の 2 回目を作るため）。
function Get-Date { param([string]$Format) $d = [datetime]::new(2026, 10, 5, 12, 34, 56, [DateTimeKind]::Utc); if ($Format) { $d.ToString($Format) } else { $d } }
function Get-CimInstance { param($ClassName, $Property) [pscustomobject]@{ Architecture = 9 } }
function Invoke-WebRequest {
    param([string]$Uri, [string]$OutFile, [switch]$UseBasicParsing)
    $b = if ($Uri -like '*binary=watchdog*') { 'watchdog' } else { 'agent' }
    $f = Join-Path $Served $b
    if ($OutFile) { Copy-Item $f $OutFile -Force; return }
    $h = (Get-FileHash $f -Algorithm SHA256).Hash.ToLower()
    [pscustomobject]@{ Content = ('{"platform":"windows","checksum":"' + $h + '"}') }
}
. (Join-Path $Root 'update.ps1') -InstallDir (Join-Path $Root 'EDRAgent') -ServerUrl 'http://edr.test'
function Assert-Administrator { }
Invoke-Update
`

type psEnv struct {
	root, install, bin, log, served string
}

func newPsEnv(t *testing.T) psEnv {
	t.Helper()
	if runtime.GOOS == "windows" {
		// 検査しているのはスクリプトの手順で、Windows 固有の部分（サービス・CIM・
		// 管理者判定）は関数で差し替えている。Linux の pwsh で確かめたものを、
		// 費用の高い Windows ランナーで重ねて流す理由が無い。
		t.Skip("Linux の pwsh で流す検査")
	}
	if _, err := exec.LookPath("pwsh"); err != nil {
		t.Skip("pwsh がありません（GitHub の ubuntu ランナーには入っている）")
	}
	root := t.TempDir()
	e := psEnv{
		root:    root,
		install: filepath.Join(root, "EDRAgent"),
		log:     filepath.Join(root, "calls.log"),
		served:  filepath.Join(root, "served"),
	}
	e.bin = filepath.Join(e.install, "bin")
	for _, d := range []string{e.bin, e.served, filepath.Join(root, "tmp")} {
		must(t, os.MkdirAll(d, 0o755))
	}
	must(t, os.WriteFile(filepath.Join(e.bin, "edr-agent.exe"), []byte(scriptOldAgent), 0o755))
	must(t, os.WriteFile(filepath.Join(e.bin, "edr-watchdog.exe"), []byte(scriptOldWatchdog), 0o755))
	must(t, os.WriteFile(filepath.Join(e.install, "agent.toml"), []byte("[server]\nurl = \"http://edr.test\"\n"), 0o644))
	must(t, os.WriteFile(filepath.Join(e.install, "agent.sha256"), []byte(digest([]byte(scriptOldAgent))), 0o600))
	must(t, os.WriteFile(filepath.Join(e.served, "agent"), []byte(scriptNewAgent), 0o644))
	must(t, os.WriteFile(filepath.Join(e.served, "watchdog"), []byte(scriptNewWatchdog), 0o644))

	// 入口（Invoke-Update を呼んで exit する部分）だけを外して読み込む。
	src := readFile(t, updatePs1Path)
	i := strings.Index(src, "# ─── Entry point")
	if i < 0 {
		t.Fatal("update.ps1 に Entry point の節がありません")
	}
	must(t, os.WriteFile(filepath.Join(root, "update.ps1"), []byte(src[:i]), 0o644))
	must(t, os.WriteFile(filepath.Join(root, "harness.ps1"), []byte(psHarness), 0o644))
	return e
}

func (e psEnv) placeStaged(t *testing.T) {
	t.Helper()
	for n, c := range scriptStaged {
		if strings.HasSuffix(n, ".new") {
			n += ".exe"
		}
		must(t, os.WriteFile(filepath.Join(e.install, n), []byte(c), 0o644))
	}
}

func (e psEnv) run(t *testing.T, startFails bool) (string, error) {
	t.Helper()
	args := []string{"-NoProfile", "-NonInteractive", "-File", filepath.Join(e.root, "harness.ps1"),
		"-Root", e.root, "-Served", e.served, "-Log", e.log}
	if startFails {
		args = append(args, "-StartFails")
	}
	out, err := exec.Command("pwsh", args...).CombinedOutput()
	return string(out), err
}

// winNames は scriptStaged の名前を Windows の形（.new → .new.exe）にする。
func winStaged(moved map[string]bool) (map[string]string, map[string]bool) {
	files := map[string]string{}
	mv := map[string]bool{}
	for n, c := range scriptStaged {
		w := n
		if strings.HasSuffix(n, ".new") {
			w += ".exe"
		}
		files[w] = c
		if moved[n] {
			mv[w] = true
		}
	}
	return files, mv
}

func checkPsStaged(t *testing.T, dataDir string, moved map[string]bool, out string) string {
	t.Helper()
	files, mv := winStaged(moved)
	asides, _ := filepath.Glob(filepath.Join(dataDir, "update-*"))
	aside := ""
	if len(asides) == 1 {
		aside = asides[0]
	} else if len(mv) > 0 {
		t.Fatalf("退避先が 1 つではありません: %v\n%s", asides, out)
	}
	for n, c := range files {
		_, inData := os.Stat(filepath.Join(dataDir, n))
		if mv[n] {
			if inData == nil {
				t.Errorf("%s が残っています\n%s", n, out)
			}
			if got, err := os.ReadFile(filepath.Join(aside, n)); err != nil || string(got) != c {
				t.Errorf("退避先の %s = %q, %v", n, got, err)
			}
		} else if got, err := os.ReadFile(filepath.Join(dataDir, n)); err != nil || string(got) != c {
			t.Errorf("%s が元の場所に元の中身でありません: %q, %v\n%s", n, got, err, out)
		}
	}
	return aside
}

func TestUpdatePs1SetsAsideStagedUpdate(t *testing.T) {
	e := newPsEnv(t)
	e.placeStaged(t)
	out, err := e.run(t, false)
	if err != nil {
		t.Fatalf("update.ps1 が失敗しました: %v\n%s", err, out)
	}
	if got := read(t, filepath.Join(e.bin, "edr-agent.exe")); got != scriptNewAgent {
		t.Fatalf("入れ替わっていません: %q\n%s", got, out)
	}
	all := map[string]bool{}
	for n := range scriptStaged {
		all[n] = true
	}
	checkPsStaged(t, e.install, all, out)
	if got := read(t, filepath.Join(e.install, "agent.sha256")); got != digest([]byte(scriptNewAgent)) {
		t.Errorf("agent.sha256 = %q", got)
	}
	if !strings.Contains(out, "Set aside: .update-pending") ||
		strings.Index(out, "Set aside: .update-pending") > strings.Index(out, "Starting service") {
		t.Errorf("起動より前に退避していません:\n%s", out)
	}
}

func TestUpdatePs1RepairsLeftoversWhenAlreadyCurrent(t *testing.T) {
	e := newPsEnv(t)
	must(t, os.WriteFile(filepath.Join(e.bin, "edr-agent.exe"), []byte(scriptNewAgent), 0o755))
	e.placeStaged(t)
	out, err := e.run(t, false)
	if err != nil {
		t.Fatalf("update.ps1 が失敗しました: %v\n%s", err, out)
	}
	checkPsStaged(t, e.install, agentStagedNames, out)
	if got := read(t, filepath.Join(e.install, "agent.sha256")); got != digest([]byte(scriptNewAgent)) {
		t.Errorf("agent.sha256 が直っていません: %q\n%s", got, out)
	}
	if b, _ := os.ReadFile(e.log); strings.Contains(string(b), "stop") {
		t.Errorf("入れ替えないのにサービスを止めました: %s", b)
	}
}

func TestUpdatePs1RollbackRestoresStagedUpdate(t *testing.T) {
	e := newPsEnv(t)
	e.placeStaged(t)
	out, err := e.run(t, true)
	if err == nil && !strings.Contains(out, "Rolled back") {
		t.Fatalf("起動しないのに成功しました:\n%s", out)
	}
	if got := read(t, filepath.Join(e.bin, "edr-agent.exe")); got != scriptOldAgent {
		t.Errorf("実体が戻っていません: %q\n%s", got, out)
	}
	if got := read(t, filepath.Join(e.install, "agent.sha256")); got != digest([]byte(scriptOldAgent)) {
		t.Errorf("agent.sha256 が戻っていません: %q", got)
	}
	checkPsStaged(t, e.install, nil, out)
}

func TestUpdatePs1DoesNotReuseAnEarlierAsideDir(t *testing.T) {
	e := newPsEnv(t)
	e.placeStaged(t)
	if out, err := e.run(t, false); err != nil {
		t.Fatalf("1 回目: %v\n%s", err, out)
	}
	must(t, os.WriteFile(filepath.Join(e.install, ".update-pending"), []byte("second"), 0o644))
	// 2 回目は実体が最新なので、エージェントの印だけを片付ける経路。
	out, err := e.run(t, false)
	if err != nil {
		t.Fatalf("2 回目: %v\n%s", err, out)
	}
	if got := read(t, filepath.Join(e.install, "update-20261005T123456Z", ".update-pending")); got != scriptStaged[".update-pending"] {
		t.Errorf("1 回目の退避が上書きされました: %q", got)
	}
	if got := read(t, filepath.Join(e.install, "update-20261005T123456Z-2", ".update-pending")); got != "second" {
		t.Errorf("2 回目の退避先 = %q\n%s", got, out)
	}
}
