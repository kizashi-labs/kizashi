package handlers

import (
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/gin-gonic/gin"
)

// InstallerHandler serves agent installer scripts and binary downloads.
type InstallerHandler struct {
	serverURL string
	binDir    string // directory containing edr-agent-* binaries (AGENT_BIN_DIR)
	// caCertPath is set when ingestion runs mTLS (INGESTION_TLS_ENABLED=true):
	// the generated scripts then carry this CA and wire the client certificate.
	caCertPath string
}

// SetIngestionTLS makes the generated installers target an mTLS ingestion,
// trusting the CA at caCertPath (CERT_DIR/ca.crt — the one ingestion signs
// agent certificates with and serves its own certificate from).
//
// **サーバが配るインストーラは平文専用だった**（台帳 P1-13）。Windows 版は
// ca_cert を書かず、sh 版の --enroll は登録そのものを平文で掛けるので、
// ingestion を mTLS にするとどちらも端末を 1 台も繋げられなかった。
func (h *InstallerHandler) SetIngestionTLS(caCertPath string) { h.caCertPath = caCertPath }

// platformCA returns the CA PEM to embed in a script, "" when ingestion is
// plaintext. An unreadable CA is an error: handing out a script that cannot
// connect is worse than refusing.
func (h *InstallerHandler) platformCA() (string, error) {
	if h.caCertPath == "" {
		return "", nil
	}
	b, err := os.ReadFile(h.caCertPath)
	if err != nil {
		return "", fmt.Errorf("CA証明書を読めません: %w", err)
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", fmt.Errorf("CA証明書が PEM ではありません: %s", h.caCertPath)
	}
	return string(pem.EncodeToMemory(block)), nil
}

// installerTokenRe is what a token may look like when it is pasted into a
// generated script. The legacy enrollment token is a UUID and issued ones are
// "edr_et_" + base64url (store.EnrollmentTokenPrefix, migration 521);
// anything else is refused rather than escaped.
//
// **以前はクエリの token をそのままスクリプトの文字列に埋めていた。**
// `?token=$(...)` のリンクを踏ませれば、配ったスクリプトの中でそのコマンドが
// root / 管理者で走った。
var installerTokenRe = regexp.MustCompile(`^[A-Za-z0-9._~-]{0,256}$`)

// installerTokenHeader returns the enrollment token sent as
// "Authorization: Bearer <token>" ("" when there is none).
//
// **登録トークンは URL では受けない（見直し B4）。** URL はブラウザの履歴、
// リバースプロキシのアクセスログ（deploy/docker/Caddyfile の log）、Referer に
// 残る。Authorization は Caddy が既定でログから伏せる見出しで、スクリプトが
// バイナリを落とすときにも同じ形で送っている（windowsInstallScript の $headers）。
func installerTokenHeader(c *gin.Context) string {
	// 値は削らずに返す（前後の空白や改行も installerTokenRe に断らせる）。
	v := c.GetHeader("Authorization")
	if len(v) > 7 && strings.EqualFold(v[:7], "Bearer ") {
		return v[7:]
	}
	return ""
}

// errTokenInURL is the refusal for ?token=. 受け付けてから伏せても、URL は
// 既にプロキシのログと履歴に残っている。断って、送り方を変えてもらう。
const errTokenInURL = "登録トークンを URL（?token=）に載せないでください。履歴やアクセスログに残ります。" +
	"Authorization: Bearer <トークン> で送ってください（Linux / macOS はスクリプトの --token でも渡せます）"

// scriptInputs validates the token every script generator embeds and loads
// the CA. It writes the error response itself and returns ok=false.
func (h *InstallerHandler) scriptInputs(c *gin.Context) (token, caPEM string, ok bool) {
	if _, inURL := c.GetQuery("token"); inURL {
		c.JSON(http.StatusBadRequest, gin.H{"error": errTokenInURL})
		return "", "", false
	}
	token = installerTokenHeader(c)
	if !installerTokenRe.MatchString(token) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "token に使えない文字が含まれています"})
		return "", "", false
	}
	if token != "" {
		// トークンを埋め込んだスクリプトを、ブラウザやプロキシに残させない。
		c.Header("Cache-Control", "no-store")
	}
	caPEM, err := h.platformCA()
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
		return "", "", false
	}
	return token, caPEM, true
}

// shQuote は s を sh の単一引用符リテラルにする。'…' の中では $ も ` も
// 展開されず、' だけは「引用を閉じて \' を置き、引用を開き直す」形で脱出する。
// scriptInputs が token を検査するが、
// 生成器は受け取った値をそれに頼らず、展開されない形でしか埋めない。
func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// psQuote は s を PowerShell の単一引用符リテラルにする。
// '…' の中では $ も ` も展開されず、' を 2 つ重ねることだけが脱出になる。
// **PowerShell は ‘ ’ ‚ ‛ も単一引用符として扱う**ので、これらも重ねる
// （System.Management.Automation.Language.CodeGeneration と同じ扱い）。
func psQuote(s string) string {
	var b strings.Builder
	b.WriteByte('\'')
	for _, r := range s {
		switch r {
		case '\'', '\u2018', '\u2019', '\u201A', '\u201B':
			b.WriteRune(r)
		}
		b.WriteRune(r)
	}
	b.WriteByte('\'')
	return b.String()
}

// NewInstallerHandler creates a new InstallerHandler.
//
// **installer_tokens の発行・一覧・失効 API はここから外した。** サーバはその
// トークンを登録でもダウンロードでも一度も照合しておらず（登録で照合するのは
// settings.enrollment_token だけ）、管理画面はそれを渡したコマンドを出して
// いたので、どの OS でも登録に失敗していた（台帳 P1-13）。
func NewInstallerHandler(serverURL, binDir string) *InstallerHandler {
	return &InstallerHandler{serverURL: serverURL, binDir: binDir}
}

// LinuxInstaller handles GET /api/v1/installer/linux/:arch
// Returns a bash install script.
func (h *InstallerHandler) LinuxInstaller(c *gin.Context) {
	arch := c.Param("arch")
	if arch != "amd64" && arch != "arm64" {
		arch = "amd64"
	}
	token, caPEM, ok := h.scriptInputs(c)
	if !ok {
		return
	}
	service := c.DefaultQuery("service", "true") == "true"
	downloadURL := fmt.Sprintf("%s/api/v1/installer/download/linux/%s", h.serverURL, arch)
	script := linuxInstallScript(h.serverURL, downloadURL, token, service, caPEM)

	c.Header("Content-Type", "text/plain; charset=utf-8")
	c.Header("Content-Disposition", "inline; filename=install-edr-agent.sh")
	c.String(http.StatusOK, script)
}

// WindowsInstaller handles GET /api/v1/installer/windows/:arch
// Returns a PowerShell install script.
func (h *InstallerHandler) WindowsInstaller(c *gin.Context) {
	arch := c.Param("arch")
	if arch != "amd64" && arch != "arm64" {
		arch = "amd64"
	}
	downloadURL := fmt.Sprintf("%s/api/v1/installer/download/windows/%s", h.serverURL, arch)
	token, caPEM, ok := h.scriptInputs(c)
	if !ok {
		return
	}

	c.Header("Content-Type", "text/plain; charset=utf-8")
	c.Header("Content-Disposition", "inline; filename=Install-EDRAgent.ps1")
	c.String(http.StatusOK, windowsInstallScript(h.serverURL, downloadURL, token, arch, caPEM))
}

// windowsInstallScript builds the PowerShell installer served by both
// GET /api/v1/installer/windows/:arch and GET /api/v1/installer/script/:os/:arch.
//
// Both routes used to carry their own copy of this script and they had drifted:
// one wrote a `config.yaml` in `server_url: …` YAML, which the agent cannot read
// at all (`agent/internal/config/config.go` decodes TOML only), so anything
// installed through it never started. One source now, so the layout below is the
// only Windows layout this server can produce.
//
// Layout: C:\Program Files\EDR Agent\{edr-agent.exe,edr-watchdog.exe,config.toml},
// service "EDRWatchdog". The directory still differs from
// deploy/install/install.ps1 (C:\ProgramData\EDRAgent\bin + agent.toml) because
// endpoints already shipped with it and moving it would strand them — see
// docs/ops/Windowsインストーラ系統の棚卸し.md.
//
// **The service is the watchdog, not the agent.** This route used to register
// edr-agent.exe directly, which left endpoints with no supervisor and no
// self-update: the updater stages a new binary and then waits for a watchdog
// that was never installed to swap it in. Registering the agent itself would
// also give Windows two restart authorities fighting each other once a watchdog
// did arrive (the same reasoning as packaging/windows/edr-agent.wxs).
//
// The agent and the watchdog must be given the SAME --config: both derive the
// state directory from it via config.DataDir (= the config file's directory),
// and that is where the updater writes .update-pending and edr-agent.new for
// the watchdog to pick up. Point them at different files and updates stage
// forever without ever being applied.
//
// The SCM recovery settings at the end are not optional decoration. A machine
// installed on 2026-09-11 was found with RESET_PERIOD 0, no failure actions and
// FAILURE_ACTIONS_ON_NONCRASH_FAILURES FALSE — the agent could die and nothing
// would restart it. `sc.exe failure` alone only covers a crash; `failureflag 1`
// is what makes those actions apply to a non-zero exit as well, which is
// exactly how the watchdog asks the SCM to restart it after replacing itself.
// **出力は ASCII だけにする。日本語を混ぜてはならない。**
//
// PowerShell 5.1（出荷先の既定）は BOM の無いファイルを ANSI として読む。UTF-8 の
// 日本語を CP1252 として読み直すと、**スマートクォート（“ ” ‘ ’）が生まれる**。
// PowerShell はこれを文字列の区切りとして扱うので、メッセージを 1 つ入れるだけで
// **スクリプト全体がパースできなくなる**（2026-09-16 に検証機で実測。21 個生まれ、
// `The string is missing the terminator` から総崩れになった）。
//
// BOM を付ければファイル実行は直るが、**今度は `iwr | iex` が壊れる** ——
// Invoke-WebRequest は BOM を落とさず、先頭の U+FEFF を受け取った
// Invoke-Expression が `The term '<U+FEFF>#' is not recognized` で失敗する（同日実測）。
// **どちらの符号化でも両立しない。** 非 ASCII を出さないことだけが両立する。
//
// 日本語の説明は docs と、このファイルのコメント（配られない）に置く。
// `installer_windows_recovery_test.go` が出力の非 ASCII を落とす。
// caPEM が空でなければ ingestion は mTLS。CA を ca.crt に置き、設定に
// ca_cert / client_cert / client_key を書く（証明書と鍵は、初回起動時に
// エージェントが enrollment.token で登録して同じディレクトリに置く）。
func windowsInstallScript(serverURL, downloadURL, token, arch, caPEM string) string {
	// Build the PowerShell script with regular string concatenation to avoid
	// backtick conflicts inside Go raw string literals.
	bq := "`"
	watchdogURL := fmt.Sprintf("%s/api/v1/agents/download?platform=windows&arch=%s&binary=watchdog",
		serverURL, arch)

	return "# EDR Platform Agent Installer for Windows/" + arch + "\n" +
		"# Run from an elevated PowerShell (Administrator).\n\n" +
		// 途中で失敗したまま先へ進むと「サービスだけ居てバイナリが無い」端末を
		// 作る。deploy/install/install.ps1 と同じく Stop に倒す。
		"$ErrorActionPreference = \"Stop\"\n\n" +
		"$ServerUrl    = " + psQuote(serverURL) + "\n" +
		"$Token        = " + psQuote(token) + "\n" +
		"$DownloadUrl  = " + psQuote(downloadURL) + "\n" +
		"$WatchdogUrl  = " + psQuote(watchdogURL) + "\n" +
		// 照合の期待値（指紋なしのとき）。deploy/install/install.ps1 と同じ API。
		"$AgentSumUrl    = " + psQuote(agentChecksumURL(serverURL, "windows", arch, "agent")) + "\n" +
		"$WatchdogSumUrl = " + psQuote(agentChecksumURL(serverURL, "windows", arch, "watchdog")) + "\n" +
		// 署名済みマニフェスト上の配布物名（download_handler.go の binaryFilename と同じ形）。
		"$AgentArtifact    = " + psQuote("edr-agent-windows-"+arch+".exe") + "\n" +
		"$WatchdogArtifact = " + psQuote("edr-watchdog-windows-"+arch+".exe") + "\n" +
		"$InstallDir   = \"C:\\Program Files\\EDR Agent\"\n" +
		"$AgentExe     = \"$InstallDir\\edr-agent.exe\"\n" +
		"$WatchdogExe  = \"$InstallDir\\edr-watchdog.exe\"\n" +
		"$ConfigFile   = \"$InstallDir\\config.toml\"\n" +
		"$PidFile      = \"$InstallDir\\edr-watchdog.pid\"\n" +
		// 稼働中の端末に入れ直すとき、**走っている .exe は上書きできない**
		// （Windows がロックする）。いったん隣へ落として、検査を通してから、
		// サービスを止めた後に据える。据える前に落ちれば端末は無傷で残る。
		// **末尾は .exe のままにする。** `$AgentExe.new` のような名前にすると
		// 拡張子が PATHEXT に無いため、PowerShell の呼び出し演算子 `&` が
		// 「文書は実行できない」(CantActivateDocumentInPipeline) で拒否する。
		// 下の --version は据える前の実体に対して走るので、ここで詰まる
		// （2026-09-16 に検証機で実測）。
		"$AgentNew     = \"$InstallDir\\edr-agent.new.exe\"\n" +
		"$WatchdogNew  = \"$InstallDir\\edr-watchdog.new.exe\"\n" +
		// サービスはウォッチドッグ。エージェントを直接登録すると監督者が居らず、
		// 自己更新も完結しない。旧版のこのスクリプトが登録していた EDRAgent は
		// 下で消す。
		"$SvcName      = \"EDRWatchdog\"\n" +
		"$LegacySvc    = \"EDRAgent\"\n\n" +
		"Write-Host \"[*] Installing the EDR Platform agent...\" -ForegroundColor Cyan\n" +
		"New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null\n" +
		// **登録トークンと秘密鍵（agent.key）をここに置く。** Program Files は
		// 既定で Users に読み取りを継承するので、そのままだと端末の誰もが鍵と
		// トークンを読める。継承を切って SYSTEM と Administrators だけにする。
		// 名前ではなく SID で指定する（日本語版 Windows でも同じに効く）。
		"& icacls.exe $InstallDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null\n" +
		"if ($LASTEXITCODE -ne 0) {\n" +
		"    Write-Host \"[!] Could not restrict access to $InstallDir (icacls exit $LASTEXITCODE)\" -ForegroundColor Red; exit 1\n" +
		"}\n" +
		"New-Item -ItemType Directory -Force -Path 'C:\\ProgramData\\EDRAgent\\quarantine' | Out-Null\n\n" +
		"$headers = @{ \"Authorization\" = \"Bearer $Token\" }\n\n" +
		// -OutFile は本文が何であっても書く。配布元が 200 でエラーページや
		// プロキシの案内 HTML を返すと、**exe という名前の HTML** が置かれ、
		// サービス登録まで通ってから起動時に初めて失敗する。PE ヘッダ (MZ) と
		// 大きさを見て、その場で止める。
		"function Assert-Executable($Path, $What) {\n" +
		"    $len = (Get-Item $Path).Length\n" +
		"    $head = [System.IO.File]::ReadAllBytes($Path)[0..1]\n" +
		"    if ($len -lt 1MB -or $head[0] -ne 0x4D -or $head[1] -ne 0x5A) {\n" +
		"        Write-Host \"[!] $What is not an executable ($len bytes)\" -ForegroundColor Red\n" +
		"        Write-Host \"    The server returned something other than an exe. Inspect $Path.\"\n" +
		"        exit 1\n" +
		"    }\n" +
		"}\n\n" +
		// **サービスが Stopped になっても、子のエージェントはまだ生きていることが
		// ある。** ウォッチドッグは SCM の Stop で子に終了シグナルを送り、最大
		// 15 秒待つ（agent/cmd/watchdog/main.go の supervise）。実体を据えるのは
		// プロセスが消えてからでなければ、入れ直しが直そうとしているロックに
		// 自分で当たる。sleep で待たずに、消えたことを見る。
		"function Wait-ProcessGone($Names, $TimeoutSec) {\n" +
		"    $deadline = (Get-Date).AddSeconds($TimeoutSec)\n" +
		"    while ((Get-Date) -lt $deadline) {\n" +
		"        if (-not (Get-Process -Name $Names -ErrorAction SilentlyContinue)) { return $true }\n" +
		"        Start-Sleep -Milliseconds 500\n" +
		"    }\n" +
		"    return (-not (Get-Process -Name $Names -ErrorAction SilentlyContinue))\n" +
		"}\n\n" +
		// **落としたものは、実行する前・据える前に照合する**（見直し B18）。
		// 照合の部品は deploy/install/install.ps1 の写し（installer_verify.go）。
		// 指紋が渡されていれば、ここで署名済みマニフェストを検証する —— バイナリを
		// 落とす前に信頼の起点を確定させる（deploy/install と同じ順序）。
		windowsVerifyFragment + "\n" +
		"$TmpDir = Join-Path $env:TEMP ('edr-install-' + [guid]::NewGuid().ToString('N'))\n" +
		"New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null\n" +
		"Confirm-ReleaseAuthenticity $ServerUrl $TmpDir\n\n" +
		"Write-Host \"[*] Downloading the agent binary...\"\n" +
		"try {\n" +
		"    Invoke-WebRequest -Uri $DownloadUrl -Headers $headers " + bq + "\n" +
		"        -OutFile $AgentNew -UseBasicParsing\n" +
		"} catch {\n" +
		"    Write-Host \"[!] Download failed: $_\" -ForegroundColor Red; exit 1\n" +
		"}\n" +
		"Assert-Executable $AgentNew 'agent'\n" +
		"Confirm-DownloadHash $AgentNew $AgentArtifact $AgentSumUrl\n" +
		"Write-Host \"[+] Agent binary downloaded\" -ForegroundColor Green\n\n" +
		// ウォッチドッグが無いと、更新は staging されたまま永久に据えられない。
		// 落とせなければ中断する（エージェントだけ入れて「監督者が居ない端末」を
		// 作らない）。サーバ側に実体が無ければ 404 で例外になる。
		"Write-Host \"[*] Downloading the watchdog...\"\n" +
		"try {\n" +
		"    Invoke-WebRequest -Uri $WatchdogUrl -Headers $headers " + bq + "\n" +
		"        -OutFile $WatchdogNew -UseBasicParsing\n" +
		"} catch {\n" +
		"    Write-Host \"[!] Watchdog download failed: $_\" -ForegroundColor Red\n" +
		"    Write-Host \"    Check that AGENT_BIN_DIR on the server holds edr-watchdog-windows-" + arch + ".exe\"\n" +
		"    Write-Host \"    Installing without a watchdog leaves self-update unable to complete. Aborting.\"\n" +
		"    exit 1\n" +
		"}\n" +
		"Assert-Executable $WatchdogNew 'watchdog'\n" +
		// 下で --version を走らせるので、その前に照合する。
		"Confirm-DownloadHash $WatchdogNew $WatchdogArtifact $WatchdogSumUrl\n" +
		"Write-Host \"[+] Watchdog downloaded\" -ForegroundColor Green\n\n" +
		// 「実行できる実体か」だけを見る。--version を知らない古いウォッチドッグ
		// でも通す（知らないと flag パッケージが非 0 で終わるだけで、例外にはなら
		// ない）。落とすのは exe として起動すらできない場合。
		// 版の表示だけ。**判定には使わない。** --version は #1090 で入れたので、
		// それ以前のウォッチドッグは知らず、flag パッケージが usage を stderr へ
		// 出して非 0 で終わる。PowerShell 5.1 はその stderr を
		// $ErrorActionPreference='Stop' の下で例外に変えるので、ここだけ緩める。
		"$prevEAP = $ErrorActionPreference\n" +
		"$ErrorActionPreference = 'Continue'\n" +
		"$wdVersion = (& $WatchdogNew --version 2>&1 | Out-String).Trim()\n" +
		"$ErrorActionPreference = $prevEAP\n" +
		"Write-Host \"[*] Watchdog: $wdVersion\"\n\n" +
		// **入れ直しでエージェント ID を変えない。** サーバは
		// `ON CONFLICT (id)` で upsert するので（server/internal/store/agents.go）、
		// 新しい GUID を振ると別の端末として登録され、コンソールに同じホストが
		// 2 つ並び、元の行は stale へ落ちて履歴が切れる。
		"$AgentID = [System.Guid]::NewGuid().ToString()\n" +
		"if (Test-Path $ConfigFile) {\n" +
		"    $m = Select-String -Path $ConfigFile " + bq + "\n" +
		"        -Pattern '^\\s*id\\s*=\\s*\"([0-9a-fA-F-]{36})\"' | Select-Object -First 1\n" +
		"    if ($m) {\n" +
		"        $AgentID = $m.Matches[0].Groups[1].Value\n" +
		"        Write-Host \"[*] Reusing the existing agent id: $AgentID\"\n" +
		"    }\n" +
		"}\n" +
		"$Hostname = $env:COMPUTERNAME\n" +
		// 初回起動時にエージェントがこれを読んで登録し、使い終えたら消す
		// （agent/internal/enrollment）。**以前はトークンを置かなかったので、
		// この経路で入れた端末は一度も登録されなかった**（台帳 P1-13）。
		"if ($Token) {\n" +
		"    Set-Content -Path \"$InstallDir\\enrollment.token\" -Value $Token -NoNewline -Encoding ASCII\n" +
		"}\n" +
		windowsCABlock(caPEM) +
		"@\"\n" +
		"[agent]\n" +
		"id = \"$AgentID\"\n" +
		"hostname = \"$Hostname\"\n\n" +
		"[server]\n" +
		"url = \"$ServerUrl\"\n" +
		"grpc_port = 9090\n" +
		"ingestion_grpc_port = 9091\n" +
		"connect_timeout_sec = 30\n" +
		windowsTLSConfigLines(caPEM) + "\n" +
		"[collection]\n" +
		"process_monitoring = true\n" +
		"file_monitoring = true\n" +
		"network_monitoring = true\n" +
		"dns_monitoring = true\n" +
		"event_batch_interval_ms = 500\n" +
		"local_buffer_size_mb = 100\n" +
		"max_events_per_second = 1000\n\n" +
		"[response]\n" +
		"auto_response_enabled = true\n\n" +
		// **`file` を書きます。** これが無い版で入れた端末には `agent.log` が
		// 1 つも無く、エージェントのログはウォッチドッグが子の stdout を
		// 捕捉した `agent-stderr.log` にしか残っていませんでした
		// （2026-09-24, 検証端末 WIN-ENDPOINT-01 で実測）。その唯一の経路が
		// 壊れると全部消えます —— 2026-09-16 に実際に 0 バイトでした (#1191)。
		// エージェント側にも既定値を入れましたが、**既に入っている端末には
		// 届かない**（設定ファイルは上書きしない）ので、そちらだけでは不足です。
		"[logging]\n" +
		"level = \"info\"\n" +
		"file = \"$($InstallDir.Replace('\\','\\\\'))\\\\logs\\\\agent.log\"\n" +
		"max_size_mb = 50\n" +
		"max_backups = 3\n\n" +
		"[quarantine]\n" +
		"dir = 'C:\\ProgramData\\EDRAgent\\quarantine'\n" +
		"\"@ | Set-Content $ConfigFile -Encoding UTF8\n\n" +
		// 旧版のこのスクリプトはエージェント本体を EDRAgent として登録していた。
		// 残したままウォッチドッグを入れると、SCM とウォッチドッグの 2 つが
		// 同じエージェントを起こし合う。
		"foreach ($old in @($LegacySvc, $SvcName)) {\n" +
		"    if (Get-Service -Name $old -ErrorAction SilentlyContinue) {\n" +
		"        Write-Host \"[*] Stopping existing service: $old\"\n" +
		"        Stop-Service -Name $old -Force -ErrorAction SilentlyContinue\n" +
		"    }\n" +
		"}\n\n" +
		// 据える前に、掴んでいる者が居なくなったことを確かめる。
		// **ここで中断すればサービスは停止したまま残る** —— Start-Service で戻せる。
		"$procs = @('edr-agent', 'edr-watchdog')\n" +
		"if (-not (Wait-ProcessGone $procs 30)) {\n" +
		"    Write-Host \"[*] Processes still running; forcing them down\"\n" +
		"    Stop-Process -Name $procs -Force -ErrorAction SilentlyContinue\n" +
		"    if (-not (Wait-ProcessGone $procs 10)) {\n" +
		"        Write-Host \"[!] Could not stop the agent. Aborting before replacing anything.\" -ForegroundColor Red\n" +
		"        Write-Host \"    The service is left stopped and can be restored with Start-Service.\"\n" +
		"        exit 1\n" +
		"    }\n" +
		"}\n\n" +
		"foreach ($old in @($LegacySvc, $SvcName)) {\n" +
		"    if (Get-Service -Name $old -ErrorAction SilentlyContinue) {\n" +
		"        Write-Host \"[*] Removing existing service: $old\"\n" +
		"        & sc.exe delete $old | Out-Null\n" +
		"        Start-Sleep -Seconds 2\n" +
		"    }\n" +
		"}\n\n" +
		// ここまで来ればサービスは止まっており、ロックは外れている。
		"Move-Item -Force $AgentNew $AgentExe\n" +
		"Move-Item -Force $WatchdogNew $WatchdogExe\n\n" +
		// **実体を入れ替えたら、整合性の基準も捨てる。**
		// エージェントは起動時に自分のハッシュを agent.sha256 と突き合わせ、
		// 違えば ErrTampered を返す。それは `binary_modified` の改ざん所見として
		// サーバへ送られる（agent/cmd/agent/tamperselfprotect.go）。
		// **正規の入れ直しで版が上がると、偽の「バイナリが改ざんされた」が上がる。**
		// 消しておけば次の起動が初回扱いになり、新しい実体で基準を作り直す。
		// agent/deploy/{linux/install.sh,windows/Install-EDRAgent.ps1} は既に
		// これをやっている。**この経路だけが抜けていた。**
		"Remove-Item \"$InstallDir\\agent.sha256\" -Force -ErrorAction SilentlyContinue\n\n" +
		// **置かれたままの更新も捨てる。** ウォッチドッグは起動時に .update-pending
		// を見ると版を確かめずに入れ替えるので、残すと入れ直した実体を古い
		// staged 版で上書きする（Linux 側の place_binaries と同じ理由）。
		"foreach ($f in @('.update-pending', '.update-attempts', '.watchdog-update-pending', " +
		"'.watchdog-update-attempts', 'edr-watchdog.new.exe')) {\n" +
		"    Remove-Item (Join-Path $InstallDir $f) -Force -ErrorAction SilentlyContinue\n" +
		"}\n\n" +
		// --config は agent と watchdog で同じものを渡す。config.DataDir が
		// この置き場から更新の staging 先を決めるので、食い違うと更新が
		// 永久に適用されない。
		"$binPath = \"`\"$WatchdogExe`\" --agent `\"$AgentExe`\" --config `\"$ConfigFile`\" --pidfile `\"$PidFile`\"\"\n" +
		"New-Service -Name $SvcName -BinaryPathName $binPath " + bq + "\n" +
		"    -DisplayName \"Kizashi Watchdog\" -StartupType Automatic " + bq + "\n" +
		"    -Description \"Supervises the Kizashi agent and restarts it if it stops.\" | Out-Null\n" +
		"& sc.exe failure $SvcName reset= 86400 actions= restart/10000/restart/30000/restart/60000 | Out-Null\n" +
		"& sc.exe failureflag $SvcName 1 | Out-Null\n" +
		"Start-Service -Name $SvcName\n" +
		"Write-Host \"[+] Service started: $SvcName\" -ForegroundColor Green\n" +
		"Remove-Item $TmpDir -Recurse -Force -ErrorAction SilentlyContinue\n" +
		"Write-Host \"[+] Installation complete\" -ForegroundColor Green\n" +
		"Write-Host \"\"\n" +
		"Write-Host \"  Verify: sc.exe qc $SvcName\"\n" +
		"Write-Host \"          sc.exe qfailureflag $SvcName   # must be TRUE\"\n"
}

// Download handles GET /api/v1/installer/download/:os/:arch
// Serves the pre-built agent binary from h.binDir when available.
// Responds with manual installation instructions when the binary is not found.
func (h *InstallerHandler) Download(c *gin.Context) {
	osParam := c.Param("os")
	arch := c.Param("arch")

	// Validate os
	validOS := map[string]bool{"linux": true, "windows": true, "darwin": true}
	if !validOS[osParam] {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": fmt.Sprintf("無効なOSです: %s (linux|windows|darwin)", osParam),
		})
		return
	}

	// Validate arch
	validArch := map[string]bool{"amd64": true, "arm64": true, "386": true}
	if !validArch[arch] {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": fmt.Sprintf("無効なアーキテクチャです: %s (amd64|arm64|386)", arch),
		})
		return
	}

	filename := fmt.Sprintf("edr-agent-%s-%s", osParam, arch)
	if osParam == "windows" {
		filename += ".exe"
	}

	fullPath := filepath.Join(h.binDir, filename)

	// Prevent path traversal
	if !strings.HasPrefix(filepath.Clean(fullPath), filepath.Clean(h.binDir)) {
		c.JSON(http.StatusForbidden, gin.H{"error": "forbidden"})
		return
	}

	if _, err := os.Stat(fullPath); err == nil {
		c.FileAttachment(fullPath, filename)
		return
	}

	// Binary not found — return helpful instructions
	serverURL := h.serverURL
	linuxInstall := fmt.Sprintf(
		"curl -fsSL %s/api/v1/installer/linux/amd64 | sudo bash",
		serverURL,
	)
	windowsInstall := fmt.Sprintf(
		"Invoke-WebRequest -Uri '%s/api/v1/installer/windows/amd64' -OutFile Install-EDRAgent.ps1; .\\Install-EDRAgent.ps1",
		serverURL,
	)
	darwinInstall := fmt.Sprintf(
		"curl -fsSL %s/api/v1/installer/linux/amd64 | sudo bash",
		serverURL,
	)

	c.JSON(http.StatusNotFound, gin.H{
		"message": "エージェントバイナリが見つかりません",
		"note":    "AGENT_BIN_DIRにバイナリを配置するか、手動インストール手順を参照してください",
		"manual_install": gin.H{
			"linux":   linuxInstall,
			"windows": windowsInstall,
			"darwin":  darwinInstall,
		},
	})
}

// GenerateInstallScript handles GET /api/v1/installer/script and
// GET /api/v1/installer/script/:os/:arch
// os and arch can be supplied as path params OR query params (?os=linux&arch=amd64).
func (h *InstallerHandler) GenerateInstallScript(c *gin.Context) {
	osParam := c.Param("os")
	if osParam == "" {
		osParam = c.DefaultQuery("os", "linux")
	}
	arch := c.Param("arch")
	if arch == "" {
		arch = c.DefaultQuery("arch", "amd64")
	}
	// **arch もスクリプトにそのまま入る**（ダウンロード URL、PowerShell の文字列）。
	// 検証しないと、改行や引用符を含む arch で root / 管理者としてコマンドを
	// 走らせるスクリプトを作らせられる。token と同じく、既知の値以外は拒否する。
	if arch != "amd64" && arch != "arm64" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "無効なアーキテクチャです (amd64|arm64)"})
		return
	}
	token, caPEM, ok := h.scriptInputs(c)
	if !ok {
		return
	}

	serverURL := h.serverURL
	downloadURL := fmt.Sprintf("%s/api/v1/installer/download/%s/%s", serverURL, osParam, arch)

	switch osParam {
	case "linux":
		// **以前はここだけ別のスクリプトで、config.yaml（YAML）を書いていた。**
		// エージェントは TOML しか読まない（agent/internal/config）ので、この経路で
		// 入れた端末は起動すらしなかった。/installer/linux と同じものを返す
		// （installer_linux_restart_test.go の TestLinuxInstallRoutesServeTheSameScript）。
		c.Header("Content-Type", "text/plain; charset=utf-8")
		c.Header("Content-Disposition", "inline; filename=install-edr-agent.sh")
		c.String(http.StatusOK, linuxInstallScript(serverURL, downloadURL, token, true, caPEM))

	case "darwin":
		// Linux と同じ組み立て（登録まで共通）で、サービス登録だけ launchd にする。
		c.Header("Content-Type", "text/plain; charset=utf-8")
		c.Header("Content-Disposition", "inline; filename=install-edr-agent.sh")
		c.String(http.StatusOK, darwinInstallScript(serverURL, downloadURL, token, true, caPEM))

	case "windows":
		c.Header("Content-Type", "text/plain; charset=utf-8")
		c.Header("Content-Disposition", "inline; filename=Install-EDRAgent.ps1")
		c.String(http.StatusOK, windowsInstallScript(serverURL, downloadURL, token, arch, caPEM))

	default:
		c.JSON(http.StatusBadRequest, gin.H{
			"error": fmt.Sprintf("無効なOSです: %s (linux|windows|darwin)", osParam),
		})
	}
}

// windowsCABlock writes the platform CA next to the config (mTLS only).
// A PEM is plain ASCII, so the script stays ASCII-only.
func windowsCABlock(caPEM string) string {
	if caPEM == "" {
		return ""
	}
	return "@'\n" + strings.TrimRight(caPEM, "\n") + "\n'@ | Set-Content -Path \"$InstallDir\\ca.crt\" -Encoding ASCII\n" +
		"Write-Host \"[*] Platform CA written (ingestion runs mTLS)\"\n"
}

// windowsTLSConfigLines are the [server] keys for mTLS. TOML literal strings
// ('...') keep the backslashes of the Windows path as they are.
func windowsTLSConfigLines(caPEM string) string {
	if caPEM == "" {
		return ""
	}
	return "ca_cert = '$InstallDir\\ca.crt'\n" +
		"client_cert = '$InstallDir\\agent.crt'\n" +
		"client_key = '$InstallDir\\agent.key'\n"
}
