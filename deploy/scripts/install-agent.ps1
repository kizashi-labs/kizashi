# EDR Agent インストールスクリプト (Windows)
# 管理者権限のPowerShellで実行してください
# 使用方法:
#   & .\install-agent.ps1 -Server https://your-edr-server.com -Token YOUR_ENROLLMENT_TOKEN
#   & .\install-agent.ps1 -Server https://your-edr-server.com -Token x -Uninstall
#
# ## このスクリプトはサーバのインストーラを取ってきて流すだけ
#
# 以前はここに独自の手順を持っていて、**エージェントを EDRAgent サービスとして
# 直接登録していた（ウォッチドッグ無し）**。自動更新は「エージェントが新しい
# 実体を置いて終了し、ウォッチドッグが入れ替えて起こし直す」形なので、この
# 経路の端末では更新を置いて終了すると SCM は起こし直さない（終了コード 0 は
# 失敗ではない）。2026-09-29 に Linux の同じ構成の端末が約 3 時間黙った。
#
# しかも登録先の $Server/grpc/v1/enroll はサーバに存在せず、登録は必ず失敗して
# 「オフラインモードで続行」していた。
#
# 入れ方が複数あると、直すたびに片方が置き去りになる。サーバが配る
# インストーラ（/api/v1/installer/windows/:arch、管理画面が案内しているもの）に
# 寄せる。あちらはウォッチドッグ (EDRWatchdog) を入れ、この旧スクリプトが
# 登録した EDRAgent サービスを止めて消す。

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [string]$Server,

    [Parameter(Mandatory=$true)]
    [string]$Token,

    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"

function Write-Info  { Write-Host "[INFO]  $args" -ForegroundColor Green }
function Write-Warn  { Write-Host "[WARN]  $args" -ForegroundColor Yellow }
function Write-Error2 { Write-Host "[ERROR] $args" -ForegroundColor Red; exit 1 }

$identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]$identity
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error2 "管理者権限が必要です。PowerShellを管理者として実行してください。"
}

# この旧スクリプトが入れていた場所とサービス名。
$LegacyDir = "C:\ProgramData\EDRAgent"
$LegacySvc = "EDRAgent"

function Remove-LegacyFiles {
    # 隔離ファイルとログは調査のために残す。
    if (Test-Path $LegacyDir) {
        Get-ChildItem $LegacyDir | Where-Object { $_.Name -notin @("quarantine", "logs") } |
            Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if ($Uninstall) {
    Write-Info "EDR エージェントをアンインストール中..."
    foreach ($svc in @("EDRWatchdog", $LegacySvc)) {
        if (Get-Service -Name $svc -ErrorAction SilentlyContinue) {
            Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
            & sc.exe delete $svc | Out-Null
            Write-Info "サービスを削除しました: $svc"
        }
    }
    Remove-LegacyFiles
    Write-Info "アンインストール完了（C:\Program Files\EDR Agent は残っています。不要なら削除してください）"
    exit 0
}

# 32 ビットの PowerShell から呼ばれても、OS 側のアーキテクチャを見る。
$procArch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
$arch = if ($procArch -eq "ARM64") { "arm64" } else { "amd64" }

# 登録トークンは URL に載せない（履歴・逆プロキシのログに残る）。サーバは ?token= を
# 400 で断り、Authorization: Bearer だけで受ける（見直し B4）。
$url = "$($Server.TrimEnd('/'))/api/v1/installer/windows/$arch"
$script = Join-Path $env:TEMP "Install-EDRAgent-server.ps1"
Write-Info "サーバのインストーラを取得中: $($Server.TrimEnd('/'))/api/v1/installer/windows/$arch"
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
try {
    Invoke-WebRequest -UseBasicParsing -Uri $url -Headers @{ Authorization = "Bearer $Token" } -OutFile $script
} catch {
    Write-Error2 "インストーラを取得できません: $_"
}

& powershell -NoProfile -ExecutionPolicy Bypass -File $script
$code = $LASTEXITCODE
Remove-Item $script -Force -ErrorAction SilentlyContinue
if ($code -ne 0) {
    Write-Error2 "サーバのインストーラが失敗しました (exit $code)"
}

# サーバのインストーラが EDRAgent サービスを消した後なので、旧い置き場の
# 実体と設定を片付ける（隔離ファイルとログは残す）。
Remove-LegacyFiles
Write-Info "インストール完了（サービス: EDRWatchdog）"
