# etw-cost-measure-slope.ps1
#
# The per-event cost of the Kernel-File subscription, as a SLOPE: each mask is
# measured at three load levels, so the marginal microseconds per event come out
# of the difference instead of out of one window divided by its own event count.
#
#   A  0x1c80  what pipe_etw.go takes today
#   B  0x1c90  the same plus FILENAME (one bit: 0x1c90 -bxor 0x1c80 = 0x10)
#
# Why a slope and not a ratio: a window's CPU also contains process start-up,
# the Go runtime and this script's own logman calls. On a quiet host that fixed
# cost is the whole number (measured: 60 us/event at 360 events/s, of which
# 2.5 us was inside the callback). Three points per mask separate the intercept
# from the slope, and the slope is what adding a keyword actually costs.
#
# Needs C:\edr-etwcost\etw-cost.exe (scripts/etw-cost-pack.sh).
# Send with deploy/scripts/ssm-run-ps.sh <instance-id> <this file> 1500.
#
# ---- output is a TSV, on purpose ------------------------------------------
# SSM truncates stdout at 24,000 characters and it truncates the FRONT, so an
# earlier run of this measurement lost its header and both idle windows while
# keeping the loaded ones. Every window's full JSON is kept on the box under
# C:\edr-etwcost\win-<tag>.json; what comes back is one row per window.
#
# ASCII only (AWS CLI decodes the paramfile as cp932). Report comes back base64.
$ErrorActionPreference = 'Continue'

$Root   = 'C:\edr-etwcost'
$Exe    = Join-Path $Root 'etw-cost.exe'
$Churn  = Join-Path $Root 'churn'
$Prefix = 'EDR-EtwCost-'
$WinSec = 60

$report = New-Object System.Collections.Generic.List[string]
function Say([string]$s) { $report.Add($s) | Out-Null }
function Emit {
  $text = ($report -join "`n")
  Write-Output ("REPORT_B64:" + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text)))
}

Say ("etw-cost-slope host={0} utc={1} cores={2}" -f $env:COMPUTERNAME,
     (Get-Date).ToUniversalTime().ToString('o'), $env:NUMBER_OF_PROCESSORS)
if (-not (Test-Path -LiteralPath $Exe)) {
  Say ("[!] missing {0}" -f $Exe); Emit; exit 1
}
Say ("exe_sha256={0}" -f (Get-FileHash -LiteralPath $Exe -Algorithm SHA256).Hash.ToLower())

$mA = 0x1c80; $mB = 0x1c90; $x = $mA -bxor $mB
Say ("maskA=0x{0:x} maskB=0x{1:x} xor=0x{2:x} one_bit={3} xor_is_FILENAME={4} A_has_FILENAME={5}" -f `
     $mA, $mB, $x, ($x -ne 0 -and ($x -band ($x - 1)) -eq 0), ($x -eq 0x10), (($mA -band 0x10) -ne 0))

$ap = Get-Process -Name 'edr-agent' -ErrorAction SilentlyContinue | Select-Object -First 1
if ($null -eq $ap) { Say "[!] edr-agent not running" }
else {
  Say ("agent pid={0} started={1} sha256={2}" -f $ap.Id,
       $ap.StartTime.ToUniversalTime().ToString('o'),
       (Get-FileHash -LiteralPath $ap.Path -Algorithm SHA256).Hash.ToLower())
}
function AgentCpuMs {
  $p = Get-Process -Name 'edr-agent' -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($null -eq $p) { return -1 }
  return [math]::Round($p.TotalProcessorTime.TotalMilliseconds, 1)
}
# Only Buffers Lost is readable from outside: `logman query <name> -ets` does not
# print Events Lost for a real-time session on this box (measured 2026-11-06).
# Stated so the absence is not read as a zero.
function AgentBuffersLost {
  foreach ($l in (& logman.exe query 'EDR-Agent-NamedPipe' -ets 2>&1)) {
    $t = "$l".Trim()
    if ($t -match '^Buffers Lost:\s*(\d+)') { return [int]$Matches[1] }
  }
  return -1
}
Say ("agent_pipe_buffers_lost_before={0}" -f (AgentBuffersLost))

$cols = @('tag', 'mask', 'r11', 'wall', 'delivered', 'per_sec', 'id10', 'id11', 'id12',
          'id26', 'id27', 'id30', 'cpu_ms', 'cpu_pct_1core', 'us_ev', 'cb_us_ev',
          'ev_lost', 'rt_lost', 'bufs_written', 'op_in', 'op_out', 'act_in', 'act_out',
          'act_evict', 'agent_cpu_ms', 'left')
$rows = New-Object System.Collections.Generic.List[string]
$rows.Add($cols -join "`t") | Out-Null

function RunWindow([string]$tag, [string]$mask, [bool]$route11) {
  $log = Join-Path $Root ("win-" + $tag + ".json")
  $a0 = AgentCpuMs
  $hargs = @('-mask', $mask, '-sec', "$WinSec", '-tag', $tag)
  if ($route11) { $hargs += '-route11' }
  & $Exe @hargs 2>$null | Set-Content -LiteralPath $log -Encoding UTF8
  $a1 = AgentCpuMs
  $j = $null
  try { $j = (Get-Content -LiteralPath $log -Raw -Encoding UTF8) | ConvertFrom-Json } catch { }
  if ($null -eq $j) { $rows.Add(("{0}`t{1}`tPARSE_FAILED" -f $tag, $mask)) | Out-Null; return }
  function Id([string]$k) { if ($j.by_event_id.PSObject.Properties.Name -contains $k) { return $j.by_event_id.$k } else { return 0 } }
  $vals = @($j.tag, $j.mask, $j.route11, $j.wall_sec, $j.delivered, $j.events_per_sec,
            (Id '10'), (Id '11'), (Id '12'), (Id '26'), (Id '27'), (Id '30'),
            $j.cpu_total_ms, $j.cpu_pct_of_one_core, $j.us_per_event, $j.cb_us_per_event,
            $j.events_lost, $j.rt_buffers_lost, $j.buffers_written,
            $j.op_in_root, $j.op_out_root, $j.actor_in_root, $j.actor_out_root,
            $j.actor_evicted, [math]::Round($a1 - $a0, 1), $j.left_registered)
  $rows.Add(($vals -join "`t")) | Out-Null
}

# The generator is its own process so its CPU stays out of the figure.
function StartGen([int]$workers, [int]$sec) {
  $glog = Join-Path $Root ("gen-w" + $workers + ".json")
  return Start-Process -FilePath $Exe -PassThru -WindowStyle Hidden -RedirectStandardOutput $glog `
    -ArgumentList @('-gen', '-gendir', $Churn, '-genworkers', "$workers", '-sec', "$sec")
}
function StopGen($g, [int]$workers) {
  if ($null -eq $g) { return }
  $g.WaitForExit(20000) | Out-Null
  if (-not $g.HasExited) { Stop-Process -Id $g.Id -Force -ErrorAction SilentlyContinue }
  $glog = Join-Path $Root ("gen-w" + $workers + ".json")
  if (Test-Path -LiteralPath $glog) {
    foreach ($l in (Get-Content -LiteralPath $glog)) {
      $t = "$l".Trim()
      if ($t -match 'cycles_per_sec') { Say ("gen workers={0}: {1}" -f $workers, $t) }
    }
  }
  if (Test-Path -LiteralPath $Churn) { Remove-Item -LiteralPath $Churn -Recurse -Force -ErrorAction SilentlyContinue }
}

# ---- level 0: the box as it is -------------------------------------------
RunWindow 'a-idle' '0x1c80' $false
RunWindow 'b-idle' '0x1c90' $false

# ---- level 1: light churn ------------------------------------------------
# A and B are measured back to back under ONE generator run, so the load they
# see is the same load and not two separate ones that happened to be similar.
$g = StartGen 4 170
Start-Sleep -Seconds 15
RunWindow 'a-load4' '0x1c80' $false
RunWindow 'b-load4' '0x1c90' $false
StopGen $g 4

# ---- level 2: heavy churn ------------------------------------------------
$g = StartGen 16 230
Start-Sleep -Seconds 15
RunWindow 'a-load16' '0x1c80' $false
RunWindow 'b-load16' '0x1c90' $false
RunWindow 'b-load16-r11' '0x1c90' $true
StopGen $g 16

Say ("agent_pipe_buffers_lost_after={0}" -f (AgentBuffersLost))
Say ""
foreach ($r in $rows) { Say $r }

$left = @()
foreach ($l in (& logman.exe query -ets 2>&1)) {
  $t = "$l".Trim()
  if ($t -like "$Prefix*") { $left += ($t -split '\s+')[0] }
}
Say ""
if ($left.Count -gt 0) {
  Say ("[!!] EtwCost sessions still registered: " + ($left -join ','))
  foreach ($n in $left) {
    & logman.exe stop $n -ets 2>&1 | Out-Null
    & logman.exe delete $n -ets 2>&1 | Out-Null
  }
} else { Say "cleanup: no EDR-EtwCost-* session registered" }
Say ("agent_etw_sessions={0} (expected 9)" -f `
     (& logman.exe query -ets 2>&1 | Select-String -SimpleMatch 'EDR-Agent-').Count)
if (Test-Path -LiteralPath $Churn) { Say ("[!!] churn dir survived: " + $Churn) } else { Say "cleanup: churn dir gone" }

Emit
exit 0
