# probe-namedpipe-etw.ps1
#
# P1-22 item 3: pipe_created has read zero for months on Windows. The agent's
# pipe_etw.go subscribes to Microsoft-Windows-Kernel-File (keywords 0x1c90) and
# forwards an event as a pipe only when its FileName starts with \Device\NamedPipe\.
# This probe records what Kernel-File actually emits when a named pipe server is
# created and a client connects, so we can see which event IDs carry the pipe and
# in what path form.
#
# Safety:
#   - own session EDR-Probe-Pipe-<stamp>; never touches EDR-Agent-* sessions
#   - session is stopped with "logman stop -ets" in finally and re-checked
#   - ASCII only (Windows PowerShell 5.1 reads scripts as ANSI)
#
# Run: SSM_COMMENT="..." deploy/scripts/ssm-run-ps.sh <instance-id> scripts/probe-namedpipe-etw.ps1 600

$ErrorActionPreference = 'Continue'

$Keywords    = '0x1c90'   # same mask as agent/internal/platform/windows/pipe_etw.go
$DurationSec = 40
$MaxSamples  = 20
$RoundsAt    = @(8, 24)

$provider = '{edd08927-9cc4-4e65-b970-c2560fb5c289}'
$stamp    = (Get-Date).ToUniversalTime().ToString('yyyyMMddHHmmss')
$session  = "EDR-Probe-Pipe-$stamp"
$dir      = Join-Path $env:windir "Temp\edrprobe-pipe-$stamp"
$etl      = Join-Path $dir 'kf.etl'
$csv      = Join-Path $dir 'kf.csv'

$report = New-Object System.Collections.Generic.List[string]
function Say([string]$s) { $report.Add($s) | Out-Null }

Say "probe-namedpipe-etw"
Say ("host={0} utc={1}" -f $env:COMPUTERNAME, (Get-Date).ToUniversalTime().ToString('o'))
Say ("provider=Microsoft-Windows-Kernel-File keywords={0} duration={1}s" -f $Keywords, $DurationSec)
Say ("session={0} probe_pid={1}" -f $session, $PID)
Say ""

function Invoke-PipeRepro([int]$round) {
  # Control: an ordinary file in the same window. If this shows up and the pipes
  # do not, the provider is decoding paths fine and simply never reports pipes.
  try {
    $f = Join-Path $dir ("edrprobe-filectl-r{0}.tmp" -f $round)
    [IO.File]::WriteAllText($f, 'x')
    Remove-Item -LiteralPath $f -Force
    Say ("repro round={0} method=filectl ok" -f $round)
  } catch {
    Say ("repro round={0} method=filectl ERROR {1}" -f $round, $_.Exception.Message)
  }
  # A: in-process server + client (CreateNamedPipeW + CreateFileW on \\.\pipe\x)
  $nameA = "edrprobe-pipeA-r$round-$stamp"
  try {
    $srv = New-Object System.IO.Pipes.NamedPipeServerStream($nameA, [System.IO.Pipes.PipeDirection]::InOut, 1)
    $cli = New-Object System.IO.Pipes.NamedPipeClientStream('.', $nameA, [System.IO.Pipes.PipeDirection]::InOut)
    $cli.Connect(3000)
    $srv.WaitForConnection()
    Start-Sleep -Milliseconds 150
    $cli.Dispose(); $srv.Dispose()
    Say ("repro round={0} method=A-server+client ok" -f $round)
  } catch {
    Say ("repro round={0} method=A-server+client ERROR {1}" -f $round, $_.Exception.Message)
  }
  # B: server only, no client (pure CreateNamedPipeW)
  $nameB = "edrprobe-pipeB-r$round-$stamp"
  try {
    $srv = New-Object System.IO.Pipes.NamedPipeServerStream($nameB, [System.IO.Pipes.PipeDirection]::InOut, 1)
    Start-Sleep -Milliseconds 150
    $srv.Dispose()
    Say ("repro round={0} method=B-server-only ok" -f $round)
  } catch {
    Say ("repro round={0} method=B-server-only ERROR {1}" -f $round, $_.Exception.Message)
  }
  # C: server in this process, client from a child cmd.exe (other PID opens the pipe)
  $nameC = "edrprobe-pipeC-r$round-$stamp"
  try {
    # Buffers must be non-zero: with the .NET default (0) a write blocks until the
    # server reads, and the first run of this probe hung here past the SSM limit,
    # so the finally that stops the ETW session never ran (2026-11-16).
    $srv = New-Object System.IO.Pipes.NamedPipeServerStream($nameC, [System.IO.Pipes.PipeDirection]::InOut, 1,
             [System.IO.Pipes.PipeTransmissionMode]::Byte, [System.IO.Pipes.PipeOptions]::Asynchronous, 4096, 4096)
    $ar = $srv.BeginWaitForConnection($null, $null)
    $p = Start-Process -FilePath cmd.exe -ArgumentList "/c echo x > \\.\pipe\$nameC" -WindowStyle Hidden -PassThru
    $connected = $ar.AsyncWaitHandle.WaitOne(3000)
    if (-not $p.WaitForExit(3000)) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    if ($connected) { try { $srv.EndWaitForConnection($ar) } catch {} }
    $srv.Dispose()
    Say ("repro round={0} method=C-child-client connected={1}" -f $round, $connected)
  } catch {
    Say ("repro round={0} method=C-child-client ERROR {1}" -f $round, $_.Exception.Message)
  }
}

$started = $false
try {
  New-Item -ItemType Directory -Path $dir -Force | Out-Null
  $create = & logman.exe create trace $session -p $provider $Keywords 0xff `
              -o $etl -ets -bs 64 -nb 32 128 -max 1024 2>&1
  Say ("logman create: {0}" -f (($create | Where-Object { $_ -match '\S' }) -join ' / '))
  if ($LASTEXITCODE -ne 0) { throw "logman create failed (exit $LASTEXITCODE)" }
  $started = $true
  # Dead man's switch: if this script hangs or is killed, a scheduled task stops
  # the session anyway. finally is not enough - SSM timeout kills the process.
  $guard = "EDR-Probe-Pipe-Guard-$stamp"
  $at = (Get-Date).AddSeconds($DurationSec + 120).ToString('HH:mm')
  & schtasks.exe /Create /TN $guard /SC ONCE /ST $at /RU SYSTEM /F `
      /TR "logman.exe stop $session -ets" 2>&1 | Out-Null
  Say ("guard task {0} at {1} (exit {2})" -f $guard, $at, $LASTEXITCODE)
  $t0 = Get-Date
  $round = 0
  foreach ($at in $RoundsAt) {
    $wait = $at - ((Get-Date) - $t0).TotalSeconds
    if ($wait -gt 0) { Start-Sleep -Milliseconds ([int]($wait * 1000)) }
    $round++
    Invoke-PipeRepro $round
  }
  $wait = $DurationSec - ((Get-Date) - $t0).TotalSeconds
  if ($wait -gt 0) { Start-Sleep -Milliseconds ([int]($wait * 1000)) }
} catch {
  Say ("[!] {0}" -f $_.Exception.Message)
} finally {
  if ($started) {
    $stop = & logman.exe stop $session -ets 2>&1
    Say ("logman stop: {0}" -f (($stop | Where-Object { $_ -match '\S' }) -join ' / '))
  }
  if ($started) { & schtasks.exe /Delete /TN "EDR-Probe-Pipe-Guard-$stamp" /F 2>&1 | Out-Null }
  $left = & logman.exe query -ets 2>&1 | Select-String -SimpleMatch $session
  if ($left) { Say "[!!] probe session still registered after stop" }
  else       { Say "cleanup: probe session not in logman query -ets" }
}

if (Test-Path -LiteralPath $etl) {
  Say ("etl_bytes={0}" -f (Get-Item -LiteralPath $etl).Length)
  # CSV, not XML: one event per line, and the XML path took >10 min on 20 MB.
  $tp = & tracerpt.exe $etl -o $csv -of CSV -y 2>&1
  Say ("tracerpt: {0}" -f (($tp | Where-Object { $_ -match '\S' }) -join ' / '))
}

$byId     = @{}   # event id -> rows
$volById  = @{}   # event id -> rows carrying a \Device\HarddiskVolume path (control)
$pipeById = @{}   # event id -> rows carrying a Device\NamedPipe path
$hitById  = @{}   # tag/event id -> rows mentioning our own names
$samples  = New-Object System.Collections.Generic.List[string]
$total    = 0
$idCol    = 2     # "Event ID" column in tracerpt CSV
if (Test-Path -LiteralPath $csv) {
  $sr = New-Object System.IO.StreamReader($csv, $true)
  try {
    $hdr = $sr.ReadLine()
    $hc = $hdr.Split(',')
    for ($i = 0; $i -lt $hc.Count; $i++) { if ($hc[$i].Trim() -eq 'Event ID') { $idCol = $i } }
    while ($null -ne ($l = $sr.ReadLine())) {
      $c = $l.Split(',')
      if ($c.Count -le $idCol) { continue }
      if ($c[0].Trim() -ne 'Microsoft-Windows-Kernel-File') { continue }
      $total++
      $id = $c[$idCol].Trim()
      if (-not $byId.ContainsKey($id)) { $byId[$id] = 0 }
      $byId[$id]++
      if ($l -match '(?i)Device.HarddiskVolume') {
        if (-not $volById.ContainsKey($id)) { $volById[$id] = 0 }
        $volById[$id]++
      }
      if ($l -match '(?i)Device.NamedPipe') {
        if (-not $pipeById.ContainsKey($id)) { $pipeById[$id] = 0 }
        $pipeById[$id]++
      }
      if ($l -match '(?i)edrprobe-(pipe[ABC]|filectl)') {
        $k = $Matches[1] + "/id=$id"
        if (-not $hitById.ContainsKey($k)) { $hitById[$k] = 0 }
        $hitById[$k]++
        if ($samples.Count -lt $MaxSamples) {
          $t = ($l -replace '\s+', ' ')
          $samples.Add($t.Substring(0, [Math]::Min(500, $t.Length)))
        }
      }
    }
  } finally { $sr.Dispose() }
}

function Dump-Ids($h, [string]$title) {
  Say $title
  if ($h.Count -eq 0) { Say "  (none)"; return }
  foreach ($k in ($h.Keys | Sort-Object { [int]($_ -replace '\D', '0') })) {
    Say ("  id={0,-4} n={1}" -f $k, $h[$k])
  }
}
Say ""
Say ("kernel_file_rows={0}" -f $total)
Dump-Ids $byId     "--- all Kernel-File event IDs ---"
Dump-Ids $volById  "--- rows with a Device\HarddiskVolume path (control: paths are decoded) ---"
Dump-Ids $pipeById "--- rows with a Device\NamedPipe path ---"
Say "--- rows naming our own objects: tag/eventID -> count ---"
if ($hitById.Count -eq 0) { Say "  (none)" }
foreach ($k in ($hitById.Keys | Sort-Object)) { Say ("  {0} n={1}" -f $k, $hitById[$k]) }
Say "--- samples (our own objects) ---"
foreach ($s in $samples) { Say ("  {0}" -f $s) }

Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
# Earlier runs that died mid-way leave their work dirs behind; sweep ours only.
Get-ChildItem (Join-Path $env:windir 'Temp') -Directory -Filter 'edrprobe-pipe-*' -ErrorAction SilentlyContinue |
  ForEach-Object { Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue }
Say ("workdir_removed={0}" -f (-not (Test-Path -LiteralPath $dir)))
$leftAll = & logman.exe query -ets 2>&1 | Select-String -SimpleMatch 'EDR-Probe-Pipe'
if ($leftAll) {
  Say "[!!] PROBE SESSIONS STILL REGISTERED:"
  foreach ($l in $leftAll) { Say ("     {0}" -f $l.ToString().Trim()) }
} else {
  Say "final cleanup: no EDR-Probe-Pipe* session in logman query -ets"
}
$agentSessions = (& logman.exe query -ets 2>&1 | Select-String -SimpleMatch 'EDR-Agent-').Count
Say ("agent_etw_sessions_still_running={0}" -f $agentSessions)

$text = ($report -join "`n")
$b64  = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text))
Write-Output ("REPORT_B64:" + $b64)
exit 0
