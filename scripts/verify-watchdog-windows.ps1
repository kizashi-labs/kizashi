<#
.SYNOPSIS
    ウォッチドッグの実機確認（#1190 孤児の回収 / #1191 ログの書き先）を 1 本で回す。

.DESCRIPTION
    docs/ops/ウォッチドッグ実機確認手順.md の手順 1〜5 を実行する。

    **置き場を推測しない。** --config も BinDir も dataDir も、すべて
    `sc.exe qc EDRWatchdog` が報告する ImagePath から取り出す。手順書が
    「ここから写す。推測しない」と書いているのはまさにこの点で、端末には
    配置の異なるインストーラの痕跡が複数残るため、手で埋めると別の系統の
    ログを読んでしまう。

    署名されていない実体を据えるので、**検証端末でのみ**実行すること。
    -Swap を付けたときだけ差し替える。付けなければ今入っている実体に対して
    確認だけを行う。

.PARAMETER AgentExe
    差し替える edr-agent の実体（main から焼いたもの）。-Swap のとき必須。

.PARAMETER WatchdogExe
    差し替える edr-watchdog の実体。-Swap のとき必須。

.PARAMETER Swap
    実体を差し替える。退避を取り、agent.sha256 を消す（消さないと端末が
    自分を隔離する。理由は手順書の ★ を参照）。

.PARAMETER Revert
    退避しておいた実体に戻して終了する。確認は行わない。

.PARAMETER SkipOrphanTest
    確認 B（ウォッチドッグを強制終了して孤児が回収されるか）を行わない。
    B はサービスを一度落とすので、監視を切らせたくない端末で使う。

.EXAMPLE
    # 今入っている実体のまま、確認だけ回す
    .\verify-watchdog-windows.ps1

.EXAMPLE
    # main から焼いた実体に差し替えて確認する
    .\verify-watchdog-windows.ps1 -Swap -AgentExe .\agent-windows-amd64.exe -WatchdogExe .\watchdog-windows-amd64.exe

.EXAMPLE
    .\verify-watchdog-windows.ps1 -Revert
#>
[CmdletBinding()]
param(
    [string] $AgentExe,
    [string] $WatchdogExe,
    [switch] $Swap,
    [switch] $Revert,
    [switch] $SkipOrphanTest,
    [string] $ServiceName = 'EDRWatchdog',
    [string] $TranscriptPath
)

$ErrorActionPreference = 'Stop'

# 合否は最後にまとめて出す。途中で throw すると、**そこまでに集まった材料が
# 失われる** —— 手順書が「直らなかったときこそ 5 点が要る」と書いている材料だ。
$script:Results = [System.Collections.Generic.List[object]]::new()

function Add-Result {
    param(
        [Parameter(Mandatory)][string] $Id,
        [Parameter(Mandatory)][string] $What,
        [Parameter(Mandatory)][ValidateSet('PASS', 'FAIL', 'INFO', 'SKIP')][string] $Verdict,
        [string] $Detail = ''
    )
    $script:Results.Add([pscustomobject]@{
        Id = $Id; What = $What; Verdict = $Verdict; Detail = $Detail
    })
    $color = switch ($Verdict) {
        'PASS' { 'Green' } 'FAIL' { 'Red' } 'SKIP' { 'DarkGray' } default { 'Cyan' }
    }
    Write-Host ("  [{0}] {1,-4} {2}" -f $Id, $Verdict, $What) -ForegroundColor $color
    if ($Detail) { Write-Host ("         {0}" -f ($Detail -replace "`r?`n", "`n         ")) -ForegroundColor DarkGray }
}

function Write-Section { param([string] $Text) Write-Host "`n=== $Text ===" -ForegroundColor Yellow }

# ─── サービスから場所を取り出す ────────────────────────────────────
# ImagePath は次の形をしている:
#   "C:\ProgramData\EDRAgent\edr-watchdog.exe" --config "C:\ProgramData\EDRAgent\agent.toml"
# 引用符の有無が入れ方によって違うので、両方を受ける。
# sc.exe が報告するのは**常に Windows のパス**なので、区切りは `\` と決め打つ。
#
# ここで `Split-Path` を使ってはいけない。あれはプロバイダ経由でパスを解決する
# ので、ドライブが見えない状況（切断されたボリューム、この検査を Windows 以外で
# 流すとき）に「A drive with the name 'C' does not exist」で落ちる。
# `[System.IO.Path]::GetDirectoryName` も駄目で、**非 Windows では `\` を区切りと
# 見ないため黙って空文字を返す** —— 落ちない分こちらの方が悪い。
#
# 欲しいのは文字列としての親ディレクトリだけで、実在の確認は後段が行う。
function Split-WindowsParent {
    param([Parameter(Mandatory)][string] $Path)
    $p = $Path.TrimEnd('\')
    $i = $p.LastIndexOf('\')
    if ($i -lt 0) { return '' }
    return $p.Substring(0, $i)
}

function Get-WatchdogLayout {
    param([string] $Name)

    $qc = & sc.exe qc $Name 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) {
        throw "サービス $Name を読めません。sc.exe qc の出力:`n$qc"
    }

    $line = ($qc -split "`r?`n" | Where-Object { $_ -match 'BINARY_PATH_NAME' } | Select-Object -First 1)
    if (-not $line) { throw "BINARY_PATH_NAME が見つかりません。sc.exe qc の出力:`n$qc" }
    $imagePath = ($line -split ':', 2)[1].Trim()

    # 実体のパス（先頭のトークン）
    if ($imagePath -match '^\s*"([^"]+)"') { $exe = $Matches[1] }
    else { $exe = ($imagePath -split '\s+')[0] }

    # --config の値
    $config = $null
    if ($imagePath -match '--config\s+"([^"]+)"') { $config = $Matches[1] }
    elseif ($imagePath -match '--config\s+(\S+)') { $config = $Matches[1] }

    if (-not $config) {
        # 旗が無ければ実体の既定。cmd/watchdog/main.go の defaultConfigFile と同じ。
        $config = 'C:\ProgramData\EDRAgent\agent.toml'
        Write-Warning "ImagePath に --config がありません。既定値 $config を使います"
    }

    $binDir  = Split-WindowsParent $exe
    $dataDir = Split-WindowsParent $config

    [pscustomobject]@{
        ImagePath   = $imagePath
        WatchdogExe = $exe
        BinDir      = $binDir
        ConfigFile  = $config
        DataDir     = $dataDir
        AgentExe    = $binDir.TrimEnd('\') + '\edr-agent.exe'
    }
}

# ウォッチドッグのログを末尾から N 行読む。
# **Get-Content -Tail を使わない**（docs/ops/ウォッチドッグ実機確認手順.md の注意書き）。
# PS 5.1 は BOM の無い UTF-8 を ANSI として読み、さらに追記中のファイルでは行が
# 重なって見える。書き手が開いたままなので ReadWrite 共有で開き、UTF-8 を明示する。
function Read-LogTail {
    param([string] $Path, [int] $Lines)
    $fs = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
    try {
        $sr = New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8)
        try {
            $all = $sr.ReadToEnd() -split "`r?`n" | Where-Object { $_ -ne '' }
            return @($all | Select-Object -Last $Lines)
        } finally { $sr.Close() }
    } finally { $fs.Close() }
}

function Get-AgentProcesses {
    @(Get-Process edr-agent -ErrorAction SilentlyContinue)
}

function Stop-WatchdogService {
    param([string] $Name)
    if ((Get-Service $Name -ErrorAction SilentlyContinue).Status -ne 'Stopped') {
        Stop-Service $Name -Force
    }
    # サービスが止まっても子が残ることがある —— それがこの検証の主題そのもの。
    Start-Sleep -Seconds 5
}

# ─── 開始 ──────────────────────────────────────────────────────────
if (-not $TranscriptPath) {
    # $env:TEMP ではなく GetTempPath() を使う。Windows では同じものを指すが、
    # 環境変数が空でも落ちない（検査を Linux の pwsh で回せるようにするため）。
    $TranscriptPath = Join-Path ([System.IO.Path]::GetTempPath()) ("watchdog-verify-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date))
}
Start-Transcript -Path $TranscriptPath -Force | Out-Null
Write-Host "記録: $TranscriptPath" -ForegroundColor Cyan
Write-Host "ホスト: $env:COMPUTERNAME / $(Get-Date -Format o)" -ForegroundColor Cyan

try {
    $layout = Get-WatchdogLayout -Name $ServiceName

    Write-Section '0. サービスが実際に渡している引数（推測しない）'
    Write-Host "  ImagePath : $($layout.ImagePath)"
    Write-Host "  BinDir    : $($layout.BinDir)"
    Write-Host "  --config  : $($layout.ConfigFile)"
    Write-Host "  dataDir   : $($layout.DataDir)"

    $backupAgent    = Join-Path $layout.BinDir 'edr-agent.pre-verify.exe'
    $backupWatchdog = Join-Path $layout.BinDir 'edr-watchdog.pre-verify.exe'

    # ─── 戻す ──────────────────────────────────────────────────────
    if ($Revert) {
        Write-Section '戻し'
        if (-not (Test-Path $backupWatchdog)) { throw "退避が見つかりません: $backupWatchdog" }
        Stop-WatchdogService -Name $ServiceName
        foreach ($o in (Get-AgentProcesses)) { Stop-Process -Id $o.Id -Force -ErrorAction SilentlyContinue }
        Copy-Item $backupAgent    $layout.AgentExe    -Force
        Copy-Item $backupWatchdog $layout.WatchdogExe -Force
        # 戻した実体でも記録は合わないので、同じく消す。
        Remove-Item (Join-Path $layout.DataDir 'agent.sha256') -ErrorAction SilentlyContinue
        Start-Service $ServiceName
        Write-Host '  戻しました。' -ForegroundColor Green
        return
    }

    # ─── 1. 基準線 ────────────────────────────────────────────────
    Write-Section '1. 今の状態（これが「直った」の基準線になる）'
    $logDirBefore = Join-Path $layout.BinDir 'logs'
    if (Test-Path $logDirBefore) {
        Get-ChildItem $logDirBefore | Format-Table Name, Length, LastWriteTime | Out-String | Write-Host
    } else {
        Write-Host "  $logDirBefore は存在しません（退避先に書いている可能性がある）"
    }
    Get-Process edr-agent, edr-watchdog -ErrorAction SilentlyContinue |
        Format-Table Name, Id, StartTime, Path | Out-String | Write-Host

    # ─── 2. 差し替え ──────────────────────────────────────────────
    if ($Swap) {
        if (-not $AgentExe -or -not $WatchdogExe) { throw '-Swap には -AgentExe と -WatchdogExe が要ります' }
        foreach ($p in @($AgentExe, $WatchdogExe)) {
            if (-not (Test-Path $p)) { throw "見つかりません: $p" }
        }

        Write-Section '2. 差し替え'
        Stop-WatchdogService -Name $ServiceName

        # 止めたのに残っているエージェントは、まさに回収すべき孤児。
        $leftovers = Get-AgentProcesses
        if ($leftovers.Count -gt 0) {
            Write-Host "  サービス停止後も残っている edr-agent: $($leftovers.Id -join ', ')" -ForegroundColor Yellow
            Write-Host '  （差し替えのため止めます。これ自体は #1190 の症状の一部です）' -ForegroundColor DarkGray
            foreach ($o in $leftovers) { Stop-Process -Id $o.Id -Force -ErrorAction SilentlyContinue }
            Start-Sleep -Seconds 2
        }

        # **既にある退避は上書きしない。** -Swap を 2 回流すと、2 回目の「今の
        # 実体」は 1 回目に据えた検証用の実体で、それで退避を潰すと -Revert が
        # 元の実体に戻せなくなる。退避は最初の 1 回だけ取る。
        foreach ($pair in @(
                @{ From = $layout.AgentExe;    To = $backupAgent },
                @{ From = $layout.WatchdogExe; To = $backupWatchdog })) {
            if (Test-Path $pair.To) {
                Write-Host "  退避は既にあります。上書きしません（-Revert はこれに戻す）: $($pair.To)" -ForegroundColor Yellow
            } else {
                Copy-Item $pair.From $pair.To
                Write-Host "  退避: $($pair.To)"
            }
        }

        Copy-Item $AgentExe    $layout.AgentExe    -Force
        Copy-Item $WatchdogExe $layout.WatchdogExe -Force
        Get-FileHash $layout.AgentExe, $layout.WatchdogExe -Algorithm SHA256 |
            Format-Table Hash, Path | Out-String | Write-Host

        # ★ 消さないと端末が自分を隔離する（integrity.Check の不一致が sev10）。
        $sha = Join-Path $layout.DataDir 'agent.sha256'
        if (Test-Path $sha) {
            Remove-Item $sha -Force
            Write-Host "  $sha を消しました（手動差し替えでは誰も追随させないため）" -ForegroundColor Yellow
        }

        Start-Service $ServiceName
        Start-Sleep -Seconds 15
    }

    # ─── 3. 確認 A — ログの書き先（#1191）────────────────────────
    Write-Section '3. 確認 A — ログの書き先（#1191）'

    # --log-path の各行は `<ラベル><TAB><パス>` の形をしている（cmd/watchdog/logfile.go
    # の printLogPaths）。ラベルは最初の置き場が「通常」、以降が「候補N」で、
    # **1 つの置き場につき watchdog.log と agent-stderr.log の 2 行が出る。**
    # 行をそのままパスとして扱うと、ラベルごと Test-Path に渡して必ず外れる。
    #
    # 子プロセスの出力は [Console]::OutputEncoding で読まれる。英語版 Windows では
    # OEM コードページ（437 など）なので、UTF-8 の「通常」が化けてラベルが引けない。
    # 呼ぶ間だけ UTF-8 に切り替える。コンソールの無いホスト（ISE など）では
    # 切り替え自体が例外になるので、そのときは切り替えずに進む。
    $prevOutEnc = $null
    try {
        $prevOutEnc = [Console]::OutputEncoding
        [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    } catch {
        Write-Warning "出力の文字コードを UTF-8 にできません（ラベルが化ける可能性がある）: $($_.Exception.Message)"
    }
    try {
        $logPathOut = & $layout.WatchdogExe --config $layout.ConfigFile --log-path 2>&1 | Out-String
    } finally {
        if ($prevOutEnc) {
            try { [Console]::OutputEncoding = $prevOutEnc } catch { }
        }
    }
    Write-Host $logPathOut
    $logEntries = @(
        foreach ($l in ($logPathOut -split "`r?`n")) {
            $cols = $l -split "`t", 2
            if ($cols.Count -eq 2 -and $cols[1].Trim() -ne '') {
                [pscustomobject]@{ Label = $cols[0].Trim(); Path = $cols[1].Trim() }
            }
        }
    )
    # 順序には頼らない。ラベルとファイル名の両方で選ぶ。
    $primaryLog = $logEntries |
        Where-Object { $_.Label -eq '通常' -and $_.Path -like '*\watchdog.log' } |
        Select-Object -First 1 -ExpandProperty Path
    $primaryStderr = $logEntries |
        Where-Object { $_.Label -eq '通常' -and $_.Path -like '*\agent-stderr.log' } |
        Select-Object -First 1 -ExpandProperty Path
    # ラベルが化けて引けなかったときは、logfile.go が保証する並び（最初の置き場が
    # 先頭）に戻る。どちらで選んだかは A-1 の詳細に出す。
    $pickedBy = 'ラベル「通常」'
    if (-not $primaryLog) {
        $pickedBy = 'ラベルが引けず、先頭の置き場'
        $primaryLog = $logEntries | Where-Object { $_.Path -like '*\watchdog.log' } |
            Select-Object -First 1 -ExpandProperty Path
        $primaryStderr = $logEntries | Where-Object { $_.Path -like '*\agent-stderr.log' } |
            Select-Object -First 1 -ExpandProperty Path
    }

    if ($primaryLog -and (Test-Path $primaryLog)) {
        Add-Result -Id 'A-1' -What '--log-path の「通常」の watchdog.log が実在する' -Verdict 'PASS' -Detail "$primaryLog（$pickedBy で選択）"
    } else {
        Add-Result -Id 'A-1' -What '--log-path の「通常」の watchdog.log が実在する' -Verdict 'FAIL' `
            -Detail "答え: '$primaryLog'（--log-path の出力ごと報告に添えること）"
    }

    $declared = $null
    try {
        $ev = Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='EDRWatchdog'} -MaxEvents 5 -ErrorAction Stop
        $ev | Format-List TimeCreated, Message | Out-String | Write-Host
        $hit = $ev | Where-Object { $_.Message -match 'ログはここに書いています' } | Select-Object -First 1
        if ($hit) {
            if ($hit.Message -match '([A-Za-z]:\\[^\r\n"]+\.log)') { $declared = $Matches[1] }
            Add-Result -Id 'A-2' -What 'イベントログに書き先の申告がある' -Verdict 'PASS' -Detail $declared
        } else {
            Add-Result -Id 'A-2' -What 'イベントログに書き先の申告がある' -Verdict 'FAIL' `
                -Detail 'サービス判定かイベントログ登録の失敗。イベントの中身を報告に添えること'
        }
    } catch {
        Add-Result -Id 'A-2' -What 'イベントログに書き先の申告がある' -Verdict 'FAIL' -Detail $_.Exception.Message
    }

    if ($declared -and $primaryLog) {
        if ($declared -eq $primaryLog) {
            Add-Result -Id 'A-2b' -What '--log-path と申告が一致' -Verdict 'PASS'
        } else {
            Add-Result -Id 'A-2b' -What '--log-path と申告が一致' -Verdict 'FAIL' `
                -Detail "log-path=$primaryLog / 申告=$declared（食い違い＝退避が起きている。両方控える）"
        }
    } else {
        Add-Result -Id 'A-2b' -What '--log-path と申告が一致' -Verdict 'SKIP' -Detail '片方が取れていない'
    }

    if ($primaryLog -and (Test-Path $primaryLog)) {
        $item = Get-Item $primaryLog
        # Read-LogTail で読む。PowerShell 5.1 の Get-Content は BOM の無い UTF-8 を
        # ANSI として読むので、日本語のメッセージが化け、後段の -match が一度も当たらない。
        Read-LogTail -Path $primaryLog -Lines 30 | Out-String | Write-Host
        if ($item.Length -gt 0) {
            Add-Result -Id 'A-3' -What 'ウォッチドッグのログが 0 バイトでない' -Verdict 'PASS' `
                -Detail ("{0} バイト / 最終更新 {1:o}" -f $item.Length, $item.LastWriteTime)
        } else {
            Add-Result -Id 'A-3' -What 'ウォッチドッグのログが 0 バイトでない' -Verdict 'FAIL' `
                -Detail ("0 バイト / 最終更新 {0:o} —— これが再発。--log-path の全出力を添えること" -f $item.LastWriteTime)
        }
    } else {
        Add-Result -Id 'A-3' -What 'ウォッチドッグのログが 0 バイトでない' -Verdict 'SKIP' -Detail 'A-1 が取れていない'
    }

    # agent-stderr.log は 0 バイトでも正常（子はパニック時しか書かない）。
    # パスは親ディレクトリから組み立てず、--log-path が「通常」として挙げた行を使う。
    if ($primaryStderr -and (Test-Path $primaryStderr)) {
        Add-Result -Id 'A-4' -What 'agent-stderr.log（0 バイトでも正常）' -Verdict 'INFO' `
            -Detail ("{0} : {1} バイト" -f $primaryStderr, (Get-Item $primaryStderr).Length)
    }

    # ─── 4. 確認 B — 孤児の回収（#1190）──────────────────────────
    if ($SkipOrphanTest) {
        Add-Result -Id 'B' -What '孤児の回収（#1190）' -Verdict 'SKIP' -Detail '-SkipOrphanTest'
    } else {
        Write-Section '4. 確認 B — 孤児の回収（#1190）'

        # @() で包む。関数の出力は展開されるので、0 個だと $null、1 個だと単体が返る。
        $before = @(Get-AgentProcesses)
        # 殺す前の PID を控える。B-4 は「復旧後に残った 1 つが、これとは別の
        # 新しいエージェントであること」を見る。
        $beforeIds = @($before | ForEach-Object { $_.Id })
        Write-Host "  B-1 平常時の edr-agent: $($before.Count) 個 [$($beforeIds -join ', ')]"
        if ($before.Count -ne 1) {
            Add-Result -Id 'B-1' -What '平常時に edr-agent が 1 つ' -Verdict 'FAIL' `
                -Detail "$($before.Count) 個。既に二重化している可能性がある"
        } else {
            Add-Result -Id 'B-1' -What '平常時に edr-agent が 1 つ' -Verdict 'PASS'
        }

        $lock = Join-Path $layout.DataDir 'edr-agent.lock'
        Add-Result -Id 'B-0' -What 'ロックファイルの所在' -Verdict 'INFO' `
            -Detail ("{0} : {1}" -f $lock, $(if (Test-Path $lock) { 'あり' } else { 'まだ無い（旧実体なら正常）' }))

        # 監督者を先に落とす＝攻撃の定石。SCM の復旧アクションが起こし直す。
        # 殺す直前の時刻を控える。B-5 はこれより後に書かれた行だけを見る
        # （前回の実行が残した行で合格しないように）。
        $killedAt = [DateTimeOffset]::Now
        Write-Host '  B-2 ウォッチドッグだけを強制終了します…'
        & taskkill /F /IM edr-watchdog.exe 2>&1 | Out-String | Write-Host

        # **決め打ちの待ち時間にしない。** 復旧アクションは
        # restart/10000/restart/30000/restart/60000（reset=86400、installer_handler.go）
        # なので、24 時間以内の 2 回目は 30 秒後、3 回目は 60 秒後に起きる。
        # 固定で 25 秒待つと、ウォッチドッグがまだ戻っていないのに「残っている
        # 孤児 1 つ」を数えて合格してしまう。
        #
        # 待つのは次の 3 つが揃うまで:
        #   - サービスが Running で、edr-watchdog が走っている
        #   - edr-agent がちょうど 1 つ
        #   - その PID が B-1 で控えたものと違う（孤児ではなく、新たに起こされたもの）
        # 3 回目の復旧（60 秒）＋孤児の停止猶予（agentlock.DefaultGrace = 15 秒）が
        # 収まるよう、上限は 90 秒にする。
        $timeoutSec = 90
        Write-Host "  B-3 SCM の復旧を待ちます（最大 $timeoutSec 秒）…"
        $deadline = (Get-Date).AddSeconds($timeoutSec)
        $recovered = $false
        $after = @()
        $watchdogUp = $false
        while ((Get-Date) -lt $deadline) {
            Start-Sleep -Seconds 3
            $svc = Get-Service $ServiceName -ErrorAction SilentlyContinue
            $wd = @(Get-Process edr-watchdog -ErrorAction SilentlyContinue)
            $watchdogUp = ($svc -and $svc.Status -eq 'Running' -and $wd.Count -gt 0)
            $after = @(Get-AgentProcesses)
            if ($watchdogUp -and $after.Count -eq 1 -and ($beforeIds -notcontains $after[0].Id)) {
                $recovered = $true
                break
            }
        }
        $waited = [int]((Get-Date) - $killedAt.LocalDateTime).TotalSeconds
        $afterIds = @($after | ForEach-Object { $_.Id })

        Get-Process edr-agent, edr-watchdog -ErrorAction SilentlyContinue |
            Format-Table Name, Id, StartTime | Out-String | Write-Host

        if ($recovered) {
            Add-Result -Id 'B-4' -What '復旧後の edr-agent がちょうど 1 つで、殺す前とは別の PID' -Verdict 'PASS' `
                -Detail ("PID {0}（殺す前 [{1}]）/ 約 {2} 秒で復旧" -f $after[0].Id, ($beforeIds -join ', '), $waited)
        } else {
            if (-not $watchdogUp) {
                $why = "ウォッチドッグが $timeoutSec 秒以内に戻らなかった（復旧アクションを sc.exe qfailure で確認）"
            } elseif ($after.Count -ne 1) {
                $why = '再発。PID と StartTime を報告に添えること'
            } else {
                $why = '残っているのは殺す前のエージェント（孤児）で、新しいエージェントが起きていない'
            }
            Add-Result -Id 'B-4' -What '復旧後の edr-agent がちょうど 1 つで、殺す前とは別の PID' -Verdict 'FAIL' `
                -Detail ("{0} 個 [{1}]（殺す前 [{2}]）—— {3}" -f $after.Count, ($afterIds -join ', '), ($beforeIds -join ', '), $why)
        }

        if ($primaryLog -and (Test-Path $primaryLog)) {
            # ログは slog の JSON 行（logfile.go の NewJSONHandler）で、
            # `{"time":"2026-09-25T12:34:56.789+09:00",...}` のように time から始まる。
            # 殺した時刻より後の行だけを残す。time が読めない行は判定に使わない。
            $tail = Read-LogTail -Path $primaryLog -Lines 400
            $fresh = @(
                foreach ($l in $tail) {
                    if ($l -match '^\s*\{"time":"([^"]+)"') {
                        $t = [DateTimeOffset]::MinValue
                        $ok = [DateTimeOffset]::TryParse($Matches[1], [System.Globalization.CultureInfo]::InvariantCulture,
                            [System.Globalization.DateTimeStyles]::None, [ref] $t)
                        if ($ok -and $t -ge $killedAt) { $l }
                    }
                }
            )
            Write-Host ("  B-2 以降にログへ書かれた行: {0} 行" -f $fresh.Count)
            $fresh | Out-String | Write-Host
            if ($fresh -match '監督下に無いエージェント') {
                Add-Result -Id 'B-5' -What '孤児を止めた記録がログにある（B-2 以降）' -Verdict 'PASS'
            } elseif (-not $watchdogUp) {
                Add-Result -Id 'B-5' -What '孤児を止めた記録がログにある（B-2 以降）' -Verdict 'FAIL' `
                    -Detail 'ウォッチドッグが戻っていないので、回収の記録も書かれようがない（B-4 を先に見る）'
            } elseif ($fresh.Count -eq 0) {
                Add-Result -Id 'B-5' -What '孤児を止めた記録がログにある（B-2 以降）' -Verdict 'FAIL' `
                    -Detail 'B-2 以降の行が 1 行も無い。戻ったウォッチドッグが別のファイルへ書いている可能性がある'
            } elseif ($recovered) {
                Add-Result -Id 'B-5' -What '孤児を止めた記録がログにある（B-2 以降）' -Verdict 'INFO' `
                    -Detail '記録が無い。孤児が最初からいなければ正常（回収するものが無かった）'
            } else {
                Add-Result -Id 'B-5' -What '孤児を止めた記録がログにある（B-2 以降）' -Verdict 'FAIL' -Detail '記録も無く、B-4 も満たしていない'
            }
        } else {
            Add-Result -Id 'B-5' -What '孤児を止めた記録がログにある（B-2 以降）' -Verdict 'SKIP' -Detail 'ログの場所が取れていない'
        }
    }

    # ─── 5. 合否 ──────────────────────────────────────────────────
    Write-Section '5. 合否'
    $script:Results | Format-Table Id, Verdict, What, Detail -Wrap | Out-String | Write-Host

    $failed = @($script:Results | Where-Object { $_.Verdict -eq 'FAIL' })
    if ($failed.Count -eq 0) {
        Write-Host '合格。未実施として残っていた実機確認は、これで埋まりました。' -ForegroundColor Green
    } else {
        Write-Host ("不合格 {0} 件。下の記録をそのまま報告に添えてください: {1}" -f $failed.Count, $TranscriptPath) -ForegroundColor Red
    }

    Write-Section '6. 報告に添えるもの'
    Write-Host "  - この記録ファイル: $TranscriptPath"
    Write-Host '  - sc.exe qc の ImagePath（上の 0 節）'
    Write-Host '  - --log-path の全出力（3 節）'
    Write-Host '  - イベントログの該当エントリ（3 節）'
    Write-Host '  - B-4 の Get-Process 出力（4 節）'
    if ($Swap) { Write-Host "`n  戻すとき: .\verify-watchdog-windows.ps1 -Revert" -ForegroundColor Cyan }
}
finally {
    Stop-Transcript | Out-Null
}
