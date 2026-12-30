# etw-priority-measure.ps1
#
# Order 29, step 2: does lowering an ETW consumer's process priority cost it
# events on a saturated small endpoint?
#
# The question matters because order 28 removed the declared 5% CPU ceiling on
# the argument that throttling an ETW consumer does not save work, it loses
# events. Lowering the priority class is the cheap alternative that is supposed
# NOT to have that cost: it only yields under contention. "Supposed" is the
# word this script exists to remove.
#
# ## What it measures
#
# One generator saturates the box (4 workers is enough on 2 vCPU -- 16 workers
# delivered no more, section 24-3). Then 60-second measurement windows run
# ALTERNATELY at Normal and BelowNormal priority, and each window reports its
# own EventsLost / RealTimeBuffersLost read from the session via ControlTraceW
# (logman does not report them for a realtime session -- 15-3).
#
# ## Why alternate rather than run all of one then all of the other
#
# The box's own activity drifts (SSM agent churn, Defender). A block design
# attributes that drift to the priority. Alternating makes the drift common to
# both arms. The rounds are reported individually, never only as an average.
#
# ## What this does NOT measure
#
# ** The agent itself is not touched. ** This runs the harness (a copy of the
# subscription, not the agent's own handler), so it answers "does a
# below-normal ETW consumer on this box lose events", not "does the agent".
# The agent's binary is not replaced, so no .manual-change is needed.
#
# Also: the priority is set from PowerShell right after Start-Process, so the
# first few milliseconds of each BelowNormal window run at Normal. Over a
# 60-second window that is under 0.01% of it.
#
# ASCII only -- the AWS CLI decodes the paramfile as cp932, and a non-ASCII
# byte folds distinct lines into one. Results are written as UTF-8.
param(
  [int]    $Rounds    = 3,
  [int]    $SampleSec = 60,
  [int]    $Workers   = 4,
  [string] $Root      = 'C:\edr-prio',
  [string] $Mask      = '0x1c90'
)

$ErrorActionPreference = 'Continue'
$Prefixes = @('EDR-EtwCost-', 'EDR-Prio-')

$report = New-Object System.Collections.Generic.List[string]
function Say([string]$s) { $report.Add($s) | Out-Null }
function Emit {
  Write-Output ("REPORT_B64:" + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($report -join "`n"))))
}
function Log([string]$s) {
  $line = ((Get-Date).ToUniversalTime().ToString('o') + ' ' + $s)
  Say $line
  Add-Content -LiteralPath (Join-Path $Root 'run.log') -Value $line -Encoding UTF8
}

$Exe = Join-Path $Root 'etw-cost.exe'
if (-not (Test-Path -LiteralPath $Exe)) {
  Say ("[!] harness not found: {0} -- run etw-cost-pack.sh with this root first" -f $Exe)
  Emit
  exit 1
}

Say ("etw-priority-measure host={0} utc={1} cores={2} rounds={3} sec={4} workers={5}" -f `
     $env:COMPUTERNAME, (Get-Date).ToUniversalTime().ToString('o'),
     [Environment]::ProcessorCount, $Rounds, $SampleSec, $Workers)

# ---- never touch the agent's own sessions -------------------------------
function AgentEtwSessions {
  return @((& logman.exe query -ets 2>&1) | Select-String -SimpleMatch 'EDR-Agent-').Count
}
function Sweep {
  $n = 0
  foreach ($l in (& logman.exe query -ets 2>&1)) {
    $t = "$l".Trim()
    foreach ($pfx in $Prefixes) {
      if ($t -like ($pfx + '*')) {
        $name = ($t -split '\s+')[0]
        & logman.exe stop $name -ets 2>&1 | Out-Null
        & logman.exe delete $name -ets 2>&1 | Out-Null
        $n = $n + 1
      }
    }
  }
  return $n
}
Say ("swept_before_run={0} agent_etw_sessions={1} (expect 9)" -f (Sweep), (AgentEtwSessions))

$genDir = Join-Path $Root 'churn'
# The churn must stay OUTSIDE the agent's watched roots, or the measurement
# measures the agent reacting to the measurement (15-7).
$lower = $genDir.ToLowerInvariant()
foreach ($w in @('c:\windows\system32', 'c:\windows\syswow64', 'c:\programdata', 'c:\users', 'c:\temp')) {
  if ($lower.StartsWith($w)) {
    Say ("[!] generator dir is inside a watched root: {0}" -f $genDir)
    Emit
    exit 1
  }
}
Say ("gen_dir={0} inside_a_watched_root=False (want False)" -f $genDir)

# ---- one measurement window at a given priority -------------------------
function RunWindow([string]$Tag, [string]$Priority) {
  $outFile = Join-Path $Root ("win-" + $Tag + ".json")
  $errFile = Join-Path $Root ("win-" + $Tag + ".err")
  # Not $args: that is an automatic variable, and assigning to it inside a
  # function is a quiet way to break the next person's edit.
  $argv = @('-mask', $Mask, '-sec', "$SampleSec", '-tag', $Tag, '-route11')

  $p = Start-Process -FilePath $Exe -ArgumentList $argv -PassThru -NoNewWindow `
                     -RedirectStandardOutput $outFile -RedirectStandardError $errFile
  $applied = 'start_failed'
  if ($null -ne $p) {
    try {
      # Cast from the string rather than [type]::$var static access, which is
      # fragile across PowerShell versions.
      $p.PriorityClass = [System.Diagnostics.ProcessPriorityClass]$Priority
      # Read it back. "I set it" and "it is set" are different claims, and the
      # whole measurement rests on the second one.
      $p.Refresh()
      $applied = "$($p.PriorityClass)"
    } catch {
      $applied = ('set_failed: ' + $_.Exception.Message)
    }
    $p.WaitForExit(($SampleSec + 120) * 1000) | Out-Null
  }

  $j = $null
  try { $j = (Get-Content -LiteralPath $outFile -Raw -Encoding UTF8) | ConvertFrom-Json } catch { }
  return [pscustomobject]@{ Json = $j; Applied = $applied; Tag = $Tag }
}

# ---- the generator ------------------------------------------------------
$gen = $null
try {
  New-Item -ItemType Directory -Force -Path $genDir | Out-Null
  $gen = Start-Process -FilePath $Exe -PassThru -NoNewWindow `
           -ArgumentList @('-gen', '-gendir', $genDir, '-genworkers', "$Workers",
                           '-sec', "$(($Rounds * 2 * ($SampleSec + 25)) + 300)") `
           -RedirectStandardOutput (Join-Path $Root 'gen.out') `
           -RedirectStandardError  (Join-Path $Root 'gen.err')
  Log ("generator pid={0} workers={1}" -f $gen.Id, $Workers)
  Start-Sleep -Seconds 20   # let the churn reach a steady rate

  $rows = New-Object System.Collections.Generic.List[object]
  for ($r = 1; $r -le $Rounds; $r++) {
    # Alternate the order round to round as well, so a systematic
    # "second window of a pair is different" effect cannot masquerade as the
    # priority's effect.
    $order = if ($r % 2 -eq 1) { @('Normal', 'BelowNormal') } else { @('BelowNormal', 'Normal') }
    foreach ($prio in $order) {
      $tag = ("r" + $r + "-" + $prio)
      Log ("window {0} priority={1}" -f $tag, $prio)
      $w = RunWindow $tag $prio
      if ($null -eq $w.Json) {
        Log ("  [!] no JSON for {0} (applied={1})" -f $tag, $w.Applied)
        $rows.Add([pscustomobject]@{ Tag=$tag; Prio=$prio; Applied=$w.Applied; Ok=$false }) | Out-Null
      } else {
        $j = $w.Json
        Log ("  applied={0} delivered={1} per_s={2} lost={3}/{4} us_ev={5} cpu_pct={6} left={7}" -f `
             $w.Applied, $j.delivered, $j.events_per_sec, $j.events_lost, $j.rt_buffers_lost,
             $j.us_per_event, $j.cpu_pct_of_one_core, $j.left_registered)
        $rows.Add([pscustomobject]@{
          Tag=$tag; Prio=$prio; Applied=$w.Applied; Ok=$true
          Delivered=$j.delivered; PerSec=$j.events_per_sec
          Lost=$j.events_lost; RtLost=$j.rt_buffers_lost
          UsEv=$j.us_per_event; CpuPct=$j.cpu_pct_of_one_core
          QueryErr=$(if ($j.PSObject.Properties.Name -contains 'query_err') { "$($j.query_err)" } else { '' })
          Left=$j.left_registered
        }) | Out-Null
      }
    }
  }

  # ---- the table, raw ---------------------------------------------------
  Say ""
  Say "--- windows, in the order they ran ---"
  Say "tag`tasked`tapplied`tdelivered`tper_s`tlost`trt_lost`tus_per_event`tcpu_pct_one_core`tquery_err`tleft"
  foreach ($row in $rows) {
    if ($row.Ok) {
      Say ("{0}`t{1}`t{2}`t{3}`t{4}`t{5}`t{6}`t{7}`t{8}`t{9}`t{10}" -f `
           $row.Tag, $row.Prio, $row.Applied, $row.Delivered, $row.PerSec,
           $row.Lost, $row.RtLost, $row.UsEv, $row.CpuPct, $row.QueryErr, $row.Left)
    } else {
      Say ("{0}`t{1}`t{2}`tWINDOW_FAILED" -f $row.Tag, $row.Prio, $row.Applied)
    }
  }

  # ---- the verdict, stated as the comparison it is ----------------------
  Say ""
  # A window whose ControlTraceW(QUERY) failed reports BOTH loss counters as 0
  # and says so only in query_err. Summing those zeros turns "we could not
  # look" into "nothing was lost" -- which is the one claim this whole
  # measurement rests on. Such a window is unusable for the verdict and is
  # named here instead. (Same trap as etw-budget-measure.ps1; this script
  # repeated it.)
  $unknown = @($rows | Where-Object { $_.Ok -and "$($_.QueryErr)".Trim() -ne '' })
  if ($unknown.Count -gt 0) {
    Say ("loss_unknown_windows={0} -- EXCLUDED from the verdict below:" -f $unknown.Count)
    foreach ($u in $unknown) {
      Say ("  {0} ({1}) query_err: {2}" -f $u.Tag, $u.Prio, $u.QueryErr)
    }
    Say ""
  }

  foreach ($prio in @('Normal', 'BelowNormal')) {
    $arm = @($rows | Where-Object {
      $_.Ok -and $_.Prio -eq $prio -and "$($_.QueryErr)".Trim() -eq ''
    })
    if ($arm.Count -eq 0) { Say ("{0}: no usable window" -f $prio); continue }
    $lostTotal   = ($arm | Measure-Object -Property Lost   -Sum).Sum
    $rtLostTotal = ($arm | Measure-Object -Property RtLost -Sum).Sum
    $perSecAvg   = ($arm | Measure-Object -Property PerSec -Average).Average
    $usAvg       = ($arm | Measure-Object -Property UsEv   -Average).Average
    $cpuAvg      = ($arm | Measure-Object -Property CpuPct -Average).Average
    Say ("{0}: windows={1} lost_total={2} rt_lost_total={3} per_s_avg={4:N1} us_per_event_avg={5:N3} cpu_pct_avg={6:N2}" -f `
         $prio, $arm.Count, $lostTotal, $rtLostTotal, $perSecAvg, $usAvg, $cpuAvg)
  }
  Say ""
  Say "Read the per-window rows, not only the averages: one window that lost events"
  Say "answers the question even if the average is 0."
}
catch {
  Say ("[!] error: " + $_.Exception.Message)
}
finally {
  if ($null -ne $gen) {
    try { Stop-Process -Id $gen.Id -Force -ErrorAction Stop } catch { }
  }
  foreach ($p in @(Get-Process -Name 'etw-cost' -ErrorAction SilentlyContinue)) {
    try { Stop-Process -Id $p.Id -Force -ErrorAction Stop } catch { }
  }
  Start-Sleep -Seconds 2
  $left = Sweep
  Say ""
  Say ("swept_after_run={0}" -f $left)
  $q = & logman.exe query -ets 2>&1
  $still = 0
  foreach ($pfx in $Prefixes) { $still = $still + @($q | Select-String -SimpleMatch $pfx).Count }
  Say ("leftover_harness_sessions={0} (expect 0) agent_sessions={1} (expect 9)" -f `
       $still, @($q | Select-String -SimpleMatch 'EDR-Agent-').Count)
  Say ("manual_change_present={0} (expect False -- the agent body was never touched)" -f `
       (Test-Path -LiteralPath 'C:\Program Files\EDR Agent\.manual-change'))
}

Emit
exit 0
