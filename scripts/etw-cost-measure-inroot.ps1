# etw-cost-measure-inroot.ps1
#
# The contrast window for 14-7 item 3: does an out-of-watched-root path get
# dropped before it can reach the shelf?
#
# Reading recordFileOp and concluding "underWatchedRoot would drop it" is what
# 14-7 already says has NOT been checked, so this measures it, both halves:
#
#   * etw-cost-measure-outroot.ps1 churns OUTSIDE the roots. If the drop works,
#     the agent's 10-minute tally shows `skipped` climbing by the load while
#     `op_recorded` does not move.
#   * this script churns INSIDE one (C:\Temp). `op_recorded` must climb. Without
#     this half, "op_recorded did not move" is indistinguishable from "the agent
#     was not receiving anything at all".
#
# It also settles a detail the order-7 design rests on and 12-2 only showed as
# raw XML: event 11 (NameDelete) carries its path in `FileName`, not `FilePath`
# like 26/27, and the shelf is keyed on lowercase NT device paths. If 11's
# FileName were a DOS path, every in-root churn under -route11 would still look
# out-of-root. So the -route11 arm here reports op_in_root: a non-zero value is
# the proof that the property name is right AND the path form is NT.
#
# Needs C:\edr-etwcost\etw-cost.exe (scripts/etw-cost-pack.sh).
# Send with deploy/scripts/ssm-run-ps.sh <instance-id> <this file> 900.
# ASCII only. Report comes back base64.
#
# ---- the in-root load is deliberately small -------------------------------
#
# Out-of-root churn is invisible to the agent's file collector (ReadDirectory-
# ChangesW only watches the roots), so it can run for minutes. In-root churn is
# NOT: every create and delete becomes a notification, a shelf lookup and an
# event, and mass deletion is exactly the shape the ransomware detectors look
# for -- this box has auto_response_enabled = true. The baseline in a quiet
# 10-minute interval is around 50 op_recorded (section 13-2), so a few thousand
# is already a hundredfold signal. 2 workers for 10 seconds is enough, and
# 1.5 million (what the out-of-root arm does) would not be.
$ErrorActionPreference = 'Continue'

$Root    = 'C:\edr-etwcost'
$Exe     = Join-Path $Root 'etw-cost.exe'
# C:\Temp IS a watched root (WindowsFileCollector's defaults), which is the
# whole point of this arm.
$Churn   = 'C:\Temp\edr-etwcost-inroot'
$Prefix  = 'EDR-EtwCost-'
$WinSec  = 45
$Workers = 2
$GenSec  = 10

$report = New-Object System.Collections.Generic.List[string]
function Say([string]$s) { $report.Add($s) | Out-Null }
function Emit {
  $text = ($report -join "`n")
  Write-Output ("REPORT_B64:" + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text)))
}

Say ("etw-cost-measure-inroot host={0} utc={1}" -f $env:COMPUTERNAME, (Get-Date).ToUniversalTime().ToString('o'))
if (-not (Test-Path -LiteralPath $Exe)) {
  Say ("[!] {0} is missing; run scripts/etw-cost-pack.sh first" -f $Exe)
  Emit
  exit 1
}

function AgentCpuMs {
  $p = Get-Process -Name 'edr-agent' -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($null -eq $p) { return -1 }
  return [math]::Round($p.TotalProcessorTime.TotalMilliseconds, 1)
}

# The window is opened FIRST and the churn happens inside it, so the whole load
# is covered by one trace. The generator is its own process (its CPU must not
# land in the harness's figure).
Say ""
Say ("=== in-root churn in {0}: {1} workers for {2}s, inside a {3}s window ===" -f $Churn, $Workers, $GenSec, $WinSec)

function RunWindowWithChurn([string]$tag, [string]$mask, [bool]$route11) {
  $a0 = AgentCpuMs
  $t0 = Get-Date
  $hargs = @('-mask', $mask, '-sec', "$WinSec", '-tag', $tag)
  if ($route11) { $hargs += '-route11' }
  $hlog = Join-Path $Root ("win-" + $tag + ".json")
  $h = Start-Process -FilePath $Exe -PassThru -WindowStyle Hidden `
         -RedirectStandardOutput $hlog -ArgumentList $hargs
  Start-Sleep -Seconds 8   # let the session come up before the churn starts
  $glog = Join-Path $Root ("gen-" + $tag + ".json")
  $g = Start-Process -FilePath $Exe -PassThru -WindowStyle Hidden `
         -RedirectStandardOutput $glog `
         -ArgumentList @('-gen', '-gendir', $Churn, '-genworkers', "$Workers", '-sec', "$GenSec")
  $g.WaitForExit(120000) | Out-Null
  if (-not $g.HasExited) { Stop-Process -Id $g.Id -Force -ErrorAction SilentlyContinue }
  $h.WaitForExit(180000) | Out-Null
  if (-not $h.HasExited) {
    Say "[!] harness did not exit; killing it (its session is swept below)"
    Stop-Process -Id $h.Id -Force -ErrorAction SilentlyContinue
  }
  $a1 = AgentCpuMs
  Say ("--- window {0} mask={1} route11={2} wall={3:N1}s agent_cpu_ms={4} ---" -f `
       $tag, $mask, $route11, ((Get-Date) - $t0).TotalSeconds, ($a1 - $a0))
  foreach ($f in @($glog, $hlog)) {
    if (-not (Test-Path -LiteralPath $f)) { Say ("  [!] no output: " + $f); continue }
    foreach ($l in (Get-Content -LiteralPath $f)) {
      $t = "$l".TrimEnd()
      if ($t -match '\S') { Say ("  " + $t) }
    }
  }
  if (Test-Path -LiteralPath $Churn) {
    Remove-Item -LiteralPath $Churn -Recurse -Force -ErrorAction SilentlyContinue
  }
}

# A: the mask the agent takes today. 26 (DeletePath) carries FilePath, so
#    op_in_root here is the control: the in-root churn DOES reach the op shelf.
RunWindowWithChurn 'a3-inroot' '0x1c80' $false
# B: plus FILENAME, with 11 routed to the op shelf the way order 7 would.
#    op_in_root here is read against A's: if 11's FileName were not an NT path,
#    this would collapse to op_out_root while A stayed in-root.
RunWindowWithChurn 'b3-inroot-route11' '0x1c90' $true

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
Say ("agent_etw_sessions={0} (expected 9)" -f `
     (& logman.exe query -ets 2>&1 | Select-String -SimpleMatch 'EDR-Agent-').Count)
if (Test-Path -LiteralPath $Churn) { Say ("[!!] churn dir survived: " + $Churn) }
else { Say "cleanup: churn dir gone" }

Emit
exit 0
