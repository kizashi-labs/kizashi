# etw-cost-measure-outroot.ps1
#
# Prices the Microsoft-Windows-Kernel-File subscription: what does one delivered
# event cost, and what would adding FILENAME(0x10) to pipe_etw.go's mask cost at
# the rate section 14-4 measured (8,008 events/s already carried, 9,343/s more)?
#
# Needs C:\edr-etwcost\etw-cost.exe, put there by scripts/etw-cost-pack.sh.
# Send with deploy/scripts/ssm-run-ps.sh <instance-id> <this file> 1800.
# ASCII only (AWS CLI decodes the paramfile as cp932). Report comes back base64.
#
# ---- what the arms are, and why they differ by exactly one bit -------------
#
#   A  0x1c80  CREATE|DELETE_PATH|RENAME_SETLINK_PATH|CREATE_NEW_FILE
#   B  0x1c90  the same plus FILENAME
#
# 0x1c90 -bxor 0x1c80 = 0x10. Section 12-6 of the results doc records three days
# lost to a comparison that moved two bits and then could not say which one had
# done the work, so the harness prints the keyword decomposition of whatever
# mask it was given and this script checks the XOR before measuring anything.
#
# Each mask is measured twice: once with the box as it is, and once under a load
# generator. The pair is what matters. A single loaded window divided by its own
# event count is not a per-event cost -- process start-up, the Go runtime and
# this script's own logman calls are in there too, and at a few hundred events a
# second they dominate (measured: 60 us/event at 360 events/s on a quiet host,
# against 2.5 us actually spent inside the callback). The marginal cost is the
# SLOPE between the two load levels, so both are taken.
#
# ---- why the load is generated outside the watched roots ------------------
#
# Two reasons, and the second is the measurement in 14-7 item 3:
#
#   1. The agent's roots are System32, SysWOW64, ProgramData, C:\Users and
#      C:\Temp. Churning inside them would push the agent's own shelves and
#      change the thing being measured.
#   2. WinSxS\Temp -- the family that generated both real bursts (14-4) -- is
#      outside those roots, so an out-of-root generator is the faithful stand-in
#      for it. Whether out-of-root paths are dropped before they can reach the
#      shelf is checked here by `skipped` going up while `op_recorded` does not.
#
# ---- safety ---------------------------------------------------------------
#
# The agent body is NOT touched: no release swapped, nothing pinned, no
# .manual-change written (that marker means the body was swapped; claiming it
# here would make the next reader throw away good numbers). ETW sessions are
# created by the harness under EDR-EtwCost-<pid>, swept before each window and
# re-queried afterwards; the agent's nine EDR-Agent-* sessions are never
# touched. The generator deletes its own tree.
$ErrorActionPreference = 'Continue'

$Root    = 'C:\edr-etwcost'
$Exe     = Join-Path $Root 'etw-cost.exe'
$Churn   = Join-Path $Root 'churn'
$Prefix  = 'EDR-EtwCost-'
$WinSec  = 60      # length of one measurement window
$Workers = 16      # 2,612 cycles/s on this box at 16 (rate probe, 2026-11-06)
$GenSec  = 420     # load must outlast the three loaded windows plus ramp-up

$report = New-Object System.Collections.Generic.List[string]
function Say([string]$s) { $report.Add($s) | Out-Null }
function Emit {
  $text = ($report -join "`n")
  Write-Output ("REPORT_B64:" + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text)))
}

Say ("etw-cost-measure-outroot host={0} utc={1}" -f $env:COMPUTERNAME, (Get-Date).ToUniversalTime().ToString('o'))

if (-not (Test-Path -LiteralPath $Exe)) {
  Say ("[!] {0} is missing; run scripts/etw-cost-pack.sh first" -f $Exe)
  Emit
  exit 1
}
Say ("exe={0} sha256={1}" -f $Exe, (Get-FileHash -LiteralPath $Exe -Algorithm SHA256).Hash.ToLower())

# ---- the one-bit check, done with -bxor and not by eye ---------------------
$mA = 0x1c80
$mB = 0x1c90
$x  = $mA -bxor $mB
Say ("maskA=0x{0:x} maskB=0x{1:x} xor=0x{2:x} one_bit={3} xor_is_FILENAME={4}" -f `
     $mA, $mB, $x, ($x -ne 0 -and ($x -band ($x - 1)) -eq 0), ($x -eq 0x10))
Say ("FILENAME_already_in_A={0} (0x10 -band 0x1c80 = 0x{1:x})" -f `
     (($mA -band 0x10) -ne 0), ($mA -band 0x10))

# ---- the agent, as it is running now --------------------------------------
$ap = Get-Process -Name 'edr-agent' -ErrorAction SilentlyContinue | Select-Object -First 1
if ($null -eq $ap) {
  Say "[!] edr-agent is not running; the calibration arm cannot be taken"
} else {
  Say ("agent pid={0} started={1} running_sha256={2}" -f $ap.Id,
       $ap.StartTime.ToUniversalTime().ToString('o'),
       (Get-FileHash -LiteralPath $ap.Path -Algorithm SHA256).Hash.ToLower())
}
function AgentCpuMs {
  $p = Get-Process -Name 'edr-agent' -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($null -eq $p) { return -1 }
  return [math]::Round($p.TotalProcessorTime.TotalMilliseconds, 1)
}
# `logman query <name> -ets` does not print Events Lost for a real-time session
# on this box (measured 2026-11-06), so only Buffers Lost is readable from the
# outside. Said here so the absence is not read as a zero.
function AgentPipeBuffersLost {
  foreach ($l in (& logman.exe query 'EDR-Agent-NamedPipe' -ets 2>&1)) {
    $t = "$l".Trim()
    if ($t -match '^Buffers Lost:\s*(\d+)') { return [int]$Matches[1] }
  }
  return -1
}

Say ("agent_pipe_buffers_lost_before={0}" -f (AgentPipeBuffersLost))
Say ("logical_cores={0}" -f $env:NUMBER_OF_PROCESSORS)

# ---- one window -----------------------------------------------------------
# The agent's CPU is sampled around the SAME window, so the harness's
# microseconds per event and the agent's can be compared. The agent's event
# count is not readable here (pipeETWDelivered is never logged -- it is only
# read by registerETWLiveness), so the event count comes from the 10-minute
# tally line afterwards via scripts/file-actor-ops-report.ps1.
function RunWindow([string]$tag, [string]$mask, [bool]$route11) {
  $a0 = AgentCpuMs
  $t0 = Get-Date
  $args = @('-mask', $mask, '-sec', "$WinSec", '-tag', $tag)
  if ($route11) { $args += '-route11' }
  $out = & $Exe @args 2>&1
  $wall = ((Get-Date) - $t0).TotalSeconds
  $a1 = AgentCpuMs
  Say ("--- window {0} mask={1} route11={2} wall={3:N1}s agent_cpu_ms={4} ---" -f `
       $tag, $mask, $route11, $wall, ($a1 - $a0))
  foreach ($l in $out) {
    $t = "$l".TrimEnd()
    if ($t -match '\S') { Say ("  " + $t) }
  }
}

# ---- 1. baseline: the box as it is ----------------------------------------
Say ""
Say "=== baseline (no generated load) ==="
RunWindow 'a0-idle' '0x1c80' $false
RunWindow 'b0-idle' '0x1c90' $false

# ---- 2. loaded ------------------------------------------------------------
# The generator runs as its OWN process: its CPU must not land in the figure.
Say ""
Say ("=== loaded (out-of-root churn in {0}, {1} workers, {2}s) ===" -f $Churn, $Workers, $GenSec)
$genLog = Join-Path $Root 'gen-outroot.json'
$gen = Start-Process -FilePath $Exe -PassThru -WindowStyle Hidden `
         -RedirectStandardOutput $genLog `
         -ArgumentList @('-gen', '-gendir', $Churn, '-genworkers', "$Workers", '-sec', "$GenSec")
Say ("generator pid={0}" -f $gen.Id)
Start-Sleep -Seconds 20   # let the churn reach a steady rate before measuring

RunWindow 'a1-load' '0x1c80' $false
RunWindow 'b1-load' '0x1c90' $false
RunWindow 'b2-load-route11' '0x1c90' $true

# ---- 3. stop and account for the load -------------------------------------
Say ""
try {
  if (-not $gen.HasExited) {
    Say ("generator still running after the windows; waiting up to 120s")
    $gen.WaitForExit(120000) | Out-Null
  }
  Say ("generator exited={0} exit_code={1}" -f $gen.HasExited, $(if ($gen.HasExited) { $gen.ExitCode } else { 'n/a' }))
} catch { Say ("generator wait: " + $_.Exception.Message) }
if (-not $gen.HasExited) {
  Say "[!] killing the generator so it cannot outlive this run"
  Stop-Process -Id $gen.Id -Force -ErrorAction SilentlyContinue
}
if (Test-Path -LiteralPath $genLog) {
  foreach ($l in (Get-Content -LiteralPath $genLog)) {
    $t = "$l".Trim()
    if ($t -match 'cycles') { Say ("  gen: " + $t) }
  }
}
if (Test-Path -LiteralPath $Churn) {
  Say ("[!] churn dir survived; removing: {0}" -f $Churn)
  Remove-Item -LiteralPath $Churn -Recurse -Force -ErrorAction SilentlyContinue
}

Say ("agent_pipe_buffers_lost_after={0}" -f (AgentPipeBuffersLost))

# ---- 4. cleanup, said out loud --------------------------------------------
$left = @()
foreach ($l in (& logman.exe query -ets 2>&1)) {
  $t = "$l".Trim()
  if ($t -like "$Prefix*") { $left += ($t -split '\s+')[0] }
}
if ($left.Count -gt 0) {
  Say ("[!!] EtwCost sessions still registered: " + ($left -join ','))
  foreach ($n in $left) {
    & logman.exe stop $n -ets 2>&1 | Out-Null
    & logman.exe delete $n -ets 2>&1 | Out-Null
  }
} else { Say "cleanup: no EDR-EtwCost-* session registered" }
$agent = (& logman.exe query -ets 2>&1 | Select-String -SimpleMatch 'EDR-Agent-').Count
Say ("agent_etw_sessions={0} (expected 9)" -f $agent)

Emit
exit 0
