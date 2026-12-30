# etw-budget-measure.ps1
#
# Order 15 of the ledger in docs/results/live-20261008-windows-file-actor-shelf-overflow.md
# ("small-endpoint budget"). 15-5 priced the file-ETW subscription at 16.5-17.8%
# of one core during a burst and then said, out loud, that it could not decide
# whether that is affordable: "the ratio against the agent's WHOLE budget is not
# measured (15-8)".
#
# This measures that denominator against the SHIPPED agent. Nothing is swapped,
# nothing is pinned, no .manual-change is written -- the agent body is not touched.
#
# ## What is read, and why in this shape
#
#   numerator    the subscription's volume and its own per-event cost, from
#                `agent/cmd/etw-cost` (the 15-section harness, rebuilt on the box
#                by scripts/etw-budget-install.ps1). It reports delivered,
#                by_event_id, EventsLost via ControlTraceW, and us_per_event.
#   denominator  the AGENT process's own CPU, from TotalProcessorTime at the two
#                edges of one of its 10-minute tally intervals.
#
# The edges are the agent's tally line rather than a stopwatch for one reason:
# that line carries `recorded` and `skipped`, which are the agent's OWN count of
# what reached handleETWEvent. Lining the window up with it makes the parallel
# session CHECKABLE against the agent instead of merely believed -- 15-8 had to
# leave that open ("no guarantee the replica costs the same as the real thing";
# "pipeETWDelivered is never logged, so the agent has no denominator"). `skipped`
# is the denominator it was missing: under out-of-root churn almost every create
# the agent decodes lands there.
#
# Load is synthetic and OUTSIDE the watched roots on purpose: the subscription
# still decodes every event (15-2) while underWatchedRoot drops them before the
# shelf (15-7), so what gets priced is the subscription, not the attribution work
# behind it.
#
# ## The promises this script keeps
#
#   - ASCII source only (the SSM paramfile is decoded as cp932); UTF-8 for every
#     result file it writes AND reads back. ASCII out folds two different paths
#     onto one row and silently sums them.
#   - The harness sweeps and deletes its own ETW session; this script sweeps
#     EDR-EtwCost-* and EDR-Budget-* before and after every phase and reports
#     what was left. A session that outlives its process stays registered with
#     the OS and breaks the next start silently.
#   - EDR-Agent-* is never touched; their count is reported every phase (9).
#   - Nothing is swallowed. A failure becomes a value in `note`, never a zero.
#   - A phase whose agent pids changed mid-interval is marked unusable rather
#     than averaged in (the updater restarts the agent on its own schedule).
param(
  [int[]]  $Levels          = @(0, 4, 2, 0),
  [int]    $SampleSec       = 60,
  [string] $Root            = 'C:\edr-budget',
  [int]    $MaxTallyWaitSec = 780,
  [string] $Mask            = '0x1c90'
)

# ---- where is the log? ask the service, do not guess ----------------------
# The two Windows verify endpoints have DIFFERENT layouts (ENDPOINT-01 keeps the log
# under "C:\Program Files\EDR Agent\logs", ENDPOINT-02 under
# "C:\ProgramData\EDRAgent\logs"), so a hard-coded path makes this script report
# nothing on one of them -- a zero that means "did not look", not "nothing
# there". Measured 2026-11-18: this script read ENDPOINT-02 as empty for that reason.
# Same resolver as scripts/file-actor-ops-report.ps1.
function Resolve-AgentLog {
    try {
        $qc = & sc.exe qc EDRWatchdog 2>$null
        $line = $qc | Where-Object { $_ -match 'BINARY_PATH_NAME' } | Select-Object -First 1
        if ($line) {
            $v = ($line -split ':', 2)[1].Trim()
            # The value may be quoted and may carry arguments.
            if ($v -match '^"([^"]+)"') { $exe = $Matches[1] }
            else { $exe = ($v -split ' ')[0] }
            $dir = Split-Path -Parent $exe
            if ($dir) {
                # The exe directory is NOT always the log's parent: install.ps1
                # puts the exe in <root>\bin and the log in <root>\logs.
                $parent = Split-Path -Parent $dir
                $tries = @((Join-Path $dir 'logs\agent.log'))
                if ($parent) { $tries += (Join-Path $parent 'logs\agent.log') }
                foreach ($candidate in $tries) {
                    if (Test-Path -LiteralPath $candidate) { return $candidate }
                }
            }
        }
    } catch { }
    # Last resort: the layouts we ship. Return the one that exists so the caller
    # reports a real absence rather than the wrong endpoint's path.
    foreach ($candidate in @('C:\Program Files\EDR Agent\logs\agent.log',
                             'C:\ProgramData\EDRAgent\logs\agent.log')) {
        if (Test-Path -LiteralPath $candidate) { return $candidate }
    }
    return 'C:\Program Files\EDR Agent\logs\agent.log'
}
$ErrorActionPreference = 'Continue'
$ResultEnc = 'UTF8'   # ASCII in, UTF-8 out
$Exe       = Join-Path $Root 'etw-cost.exe'
$GenDir    = Join-Path $Root 'churn'
$AgentLog  = Resolve-AgentLog
$Prefixes  = @('EDR-Budget-', 'EDR-EtwCost-')

$report = New-Object System.Collections.Generic.List[string]
function Say([string]$s) { $report.Add($s) | Out-Null }
function Emit {
  Write-Output ("REPORT_B64:" + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($report -join "`n"))))
}
function Log([string]$s) {
  $line = ("{0} {1}" -f (Get-Date).ToUniversalTime().ToString('o'), $s)
  Say $line
  try { Add-Content -LiteralPath (Join-Path $Root 'run.log') -Value $line -Encoding $ResultEnc } catch { }
}

Say ("etw-budget-measure host={0} utc={1} ps={2} cores={3}" -f `
     $env:COMPUTERNAME, (Get-Date).ToUniversalTime().ToString('o'),
     $PSVersionTable.PSVersion, [Environment]::ProcessorCount)

if (-not (Test-Path -LiteralPath $Exe)) {
  Say ("[!] harness missing at {0}. Run scripts/etw-budget-install.ps1 first." -f $Exe)
  Emit
  exit 2
}
New-Item -ItemType Directory -Path $GenDir -Force | Out-Null

# The churn root must be OUTSIDE the watched roots, or the shelf work lands in the
# number too. Stated rather than assumed.
$watched = @('c:\windows\system32', 'c:\windows\syswow64', 'c:\programdata', 'c:\users', 'c:\temp')
$inRoot = $false
foreach ($w in $watched) { if ($GenDir.ToLower().StartsWith($w)) { $inRoot = $true } }
Say ("gen_dir={0} inside_a_watched_root={1} (want False)" -f $GenDir, $inRoot)

# ---- sweeps ---------------------------------------------------------------
$script:SweptCount = 0
function Sweep([string]$why) {
  $q = & logman.exe query -ets 2>&1
  foreach ($l in @($q)) {
    $t = "$l".Trim()
    foreach ($p in $Prefixes) {
      if ($t -like ($p + '*')) {
        $n = ($t -split '\s+')[0]
        & logman.exe stop $n -ets 2>&1 | Out-Null
        & logman.exe delete $n -ets 2>&1 | Out-Null
        $script:SweptCount = $script:SweptCount + 1
        Log ("swept {0} ({1})" -f $n, $why)
      }
    }
  }
}
function AgentEtwSessions {
  return @((& logman.exe query -ets 2>&1) | Select-String -SimpleMatch 'EDR-Agent-').Count
}
function LeftoverSessions {
  $n = 0
  foreach ($p in $Prefixes) {
    $n = $n + @((& logman.exe query -ets 2>&1) | Select-String -SimpleMatch $p).Count
  }
  return $n
}

# ---- the agent's own CPU --------------------------------------------------
function AgentCpu {
  $ms = 0.0; $ids = @(); $ws = 0.0
  foreach ($p in @(Get-Process -Name 'edr-agent' -ErrorAction SilentlyContinue)) {
    $ms = $ms + $p.TotalProcessorTime.TotalMilliseconds
    $ws = $ws + ($p.WorkingSet64 / 1MB)
    $ids += $p.Id
  }
  return [pscustomobject]@{
    Ms = $ms; WsMb = [math]::Round($ws, 1)
    Pids = (($ids | Sort-Object) -join ','); Count = $ids.Count
  }
}

# ---- the agent's tally line, selected by ASCII keys -----------------------
$TallyKeys = @('recorded','skipped','evicted','matched','missed','expired',
               'matched_late','deferred_overflow','op_recorded','op_matched',
               'op_matched_late','op_missed','op_expired','op_evicted')
function LastTally {
  if (-not (Test-Path -LiteralPath $AgentLog)) { return $null }
  $lines = @()
  try {
    $lines = @(Get-Content -LiteralPath $AgentLog -Tail 600 -Encoding UTF8 |
               Where-Object { $_ -match '"op_recorded"' } | Select-Object -Last 1)
  } catch { return $null }
  if ($lines.Count -eq 0) { return $null }
  $o = $null
  try { $o = $lines[0] | ConvertFrom-Json } catch { return $null }
  if ($null -eq $o) { return $null }
  $t = $null
  try {
    $t = [datetime]::Parse([string]$o.time, [Globalization.CultureInfo]::InvariantCulture,
                           [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
  } catch { return $null }
  $h = @{}
  foreach ($k in $TallyKeys) {
    if ($o.PSObject.Properties.Name -contains $k) { $h[$k] = [int64]$o.$k } else { $h[$k] = -1 }
  }
  return [pscustomobject]@{ Time = $t; Counters = $h }
}
# Returns $null on timeout. A missing edge must be reported, not turned into a
# zero-length interval.
function WaitForTally([datetime]$after, [int]$maxSec) {
  $t0 = Get-Date
  while (((Get-Date) - $t0).TotalSeconds -lt $maxSec) {
    $t = LastTally
    if ($null -ne $t -and $t.Time -gt $after) { return $t }
    Start-Sleep -Seconds 5
  }
  return $null
}

# ---- one harness window ---------------------------------------------------
function RunHarness([int]$Seconds, [string]$Tag) {
  $json = Join-Path $Root ("win-" + $Tag + ".json")
  $raw = & $Exe -mask $Mask -sec $Seconds -tag $Tag -route11 2>$null
  $txt = ($raw -join "`n")
  $o = $null
  try { $o = $txt | ConvertFrom-Json } catch { }
  if ($null -eq $o) {
    # Keep whatever came back; a parse failure must not look like an empty window.
    try { Set-Content -LiteralPath ($json + '.raw') -Value $txt -Encoding $ResultEnc } catch { }
    return $null
  }
  try { Set-Content -LiteralPath $json -Value $txt -Encoding $ResultEnc } catch { }
  return $o
}

function BoxCpuSample {
  $v = -1.0
  try {
    $c = Get-Counter -Counter '\Processor(_Total)\% Processor Time' -SampleInterval 1 -MaxSamples 1 -ErrorAction Stop
    $v = [math]::Round($c.CounterSamples[0].CookedValue, 1)
  } catch { }
  return $v
}

# ---- the load generator (the harness's own -gen mode) --------------------
function StartGenerator([int]$workers, [int]$sec) {
  New-Item -ItemType Directory -Path $GenDir -Force | Out-Null
  return Start-Process -FilePath $Exe -WindowStyle Hidden -PassThru -ArgumentList @(
    '-gen', '-gendir', $GenDir, '-genworkers', ("" + $workers), '-sec', ("" + $sec))
}
function StopGenerator($p) {
  $ms = -1.0
  if ($null -eq $p) { return $ms }
  try { $p.Refresh(); $ms = [math]::Round($p.TotalProcessorTime.TotalMilliseconds, 0) } catch { }
  try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch { }
  return $ms
}

# ---- run ------------------------------------------------------------------
$rowsPath = Join-Path $Root 'phases.tsv'
$cols = @('utc','level','t0','t1','interval_s','agent_cpu_ms','agent_cpu_ms_per_s',
          'agent_pct_one_core','agent_pct_box','agent_ws_mb','pids_stable',
          'd_recorded','d_skipped','d_evicted','d_op_recorded','d_op_matched','d_op_missed',
          'agent_cand_per_s','h_per_sec','h_actor_cand_per_s','h_fn_per_s','h_del_per_s',
          'h_us_per_event','h_cb_us_per_event','h_cpu_pct_one_core','h_lost','h_rt_lost',
          'samples','box_cpu_pct','gen_cpu_ms','agent_sessions','swept','note')
if (-not (Test-Path -LiteralPath $rowsPath)) {
  Set-Content -LiteralPath $rowsPath -Value ($cols -join "`t") -Encoding $ResultEnc
}

Sweep 'pre-run'
Log ("swept_before_run={0} agent_etw_sessions={1} (expect 9)" -f $script:SweptCount, (AgentEtwSessions))

$phase = 0
foreach ($level in $Levels) {
  $phase = $phase + 1
  $row = [ordered]@{}
  foreach ($c in $cols) { $row[$c] = '' }
  $row['utc']   = (Get-Date).ToUniversalTime().ToString('o')
  $row['level'] = $level
  $note = ''
  $gen = $null
  $boxSamples = New-Object System.Collections.Generic.List[double]
  $wins = New-Object System.Collections.Generic.List[object]
  $sampleAt = @(60, 360)

  Log ("--- phase {0}/{1} level={2} ---" -f $phase, $Levels.Count, $level)
  try {
    if ($level -gt 0) {
      $gen = StartGenerator $level ($MaxTallyWaitSec + 1200)
      Log ("generator pid={0} workers={1}" -f $gen.Id, $level)
    }

    $e0 = WaitForTally ((Get-Date).ToUniversalTime()) $MaxTallyWaitSec
    if ($null -eq $e0) {
      $note = 'no tally edge0'
      Log $note
    } else {
      $cpu0 = AgentCpu
      $row['t0'] = $e0.Time.ToString('o')
      Log ("edge0 {0} agent_pids={1} cpu={2:N0}ms" -f $e0.Time.ToString('o'), $cpu0.Pids, $cpu0.Ms)

      $spanT0 = Get-Date
      $next = 0
      while ($true) {
        $el = ((Get-Date) - $spanT0).TotalSeconds
        if ($next -lt $sampleAt.Count -and $el -ge $sampleAt[$next]) {
          $tag = ("p" + $phase + "L" + $level + "s" + ($next + 1))
          Log ("harness window {0} at +{1:N0}s" -f $tag, $el)
          $w = RunHarness $SampleSec $tag
          if ($null -eq $w) {
            $note = ($note + (' harness parse failed:' + $tag)).Trim()
            Log ("  [!] no JSON from the harness for " + $tag)
          } else {
            $wins.Add($w) | Out-Null
            # The harness emits valid JSON with ZERO loss counters when
            # ControlTraceW(QUERY) itself failed, and says so only in
            # `query_err`. Reading the zeros without reading this field turns
            # "we could not look" into "nothing was lost". Carry it into the
            # note so the phase lands in the unusable pile.
            if ($w.PSObject.Properties.Name -contains 'query_err' -and
                "$($w.query_err)".Trim() -ne '') {
              $note = ($note + (' loss unknown (' + $tag + ' query_err: ' +
                                "$($w.query_err)".Trim() + ')')).Trim()
              Log ("  [!] loss counters are not readable for " + $tag + ": " + $w.query_err)
            }
            Log ("  delivered={0} per_s={1} lost={2}/{3} us_ev={4} cb_us={5} actor_cand={6} op_cand={7} note={8}" -f `
                 $w.delivered, $w.events_per_sec, $w.events_lost, $w.rt_buffers_lost,
                 $w.us_per_event, $w.cb_us_per_event, $w.actor_candidates, $w.op_candidates, $w.note)
          }
          $next = $next + 1
          continue
        }
        $b = BoxCpuSample
        if ($b -ge 0) { $boxSamples.Add($b) | Out-Null }
        $t = LastTally
        if ($null -ne $t -and $t.Time -gt $e0.Time) { break }
        if ($el -gt ($MaxTallyWaitSec + 900)) { $note = ($note + ' edge1 overdue').Trim(); break }
        Start-Sleep -Seconds 9
      }

      $e1 = LastTally
      $cpu1 = AgentCpu
      if ($null -eq $e1 -or $e1.Time -le $e0.Time) {
        $note = ($note + ' no tally edge1').Trim()
      } else {
        $row['t1'] = $e1.Time.ToString('o')
        $iv = ($e1.Time - $e0.Time).TotalSeconds
        $row['interval_s'] = [math]::Round($iv, 1)
        $dcpu = $cpu1.Ms - $cpu0.Ms
        $row['agent_cpu_ms'] = [math]::Round($dcpu, 0)
        $row['pids_stable']  = ($cpu0.Pids -eq $cpu1.Pids -and $cpu0.Count -gt 0)
        $row['agent_ws_mb']  = $cpu1.WsMb
        if ($iv -gt 0) {
          $row['agent_cpu_ms_per_s'] = [math]::Round($dcpu / $iv, 2)
          $row['agent_pct_one_core'] = [math]::Round(100.0 * $dcpu / ($iv * 1000.0), 2)
          $row['agent_pct_box']      = [math]::Round(100.0 * $dcpu / ($iv * 1000.0 * [Environment]::ProcessorCount), 2)
          foreach ($k in @('recorded','skipped','evicted','op_recorded','op_matched','op_missed')) {
            $row['d_' + $k] = $e1.Counters[$k] - $e0.Counters[$k]
          }
          $cand = ($e1.Counters['recorded'] - $e0.Counters['recorded']) +
                  ($e1.Counters['skipped']  - $e0.Counters['skipped'])
          $row['agent_cand_per_s'] = [math]::Round($cand / $iv, 1)
        }
      }
    }
  } catch {
    $note = ($note + (' error: ' + $_.Exception.Message)).Trim()
    Log $note
  } finally {
    $row['gen_cpu_ms'] = StopGenerator $gen
    Sweep ('post-phase' + $phase)
    $row['swept'] = $script:SweptCount
  }

  # ---- fold the harness windows into rates -------------------------------
  $row['samples'] = ("{0}/{1}" -f $wins.Count, $sampleAt.Count)
  if ($wins.Count -gt 0) {
    $per = @(); $actor = @(); $fn = @(); $del = @(); $us = @(); $cbus = @(); $hcpu = @()
    $lost = 0; $rtlost = 0
    foreach ($w in $wins) {
      $sec = [double]$w.wall_sec
      if ($sec -le 0) { continue }
      $per   += [double]$w.events_per_sec
      $actor += ([double]$w.actor_candidates / $sec)
      $us    += [double]$w.us_per_event
      $cbus  += [double]$w.cb_us_per_event
      $hcpu  += [double]$w.cpu_pct_of_one_core
      $i10 = 0.0; $i11 = 0.0; $i26 = 0.0; $i27 = 0.0
      if ($null -ne $w.by_event_id) {
        foreach ($p in $w.by_event_id.PSObject.Properties) {
          if ($p.Name -eq '10') { $i10 = [double]$p.Value }
          if ($p.Name -eq '11') { $i11 = [double]$p.Value }
          if ($p.Name -eq '26') { $i26 = [double]$p.Value }
          if ($p.Name -eq '27') { $i27 = [double]$p.Value }
        }
      }
      $fn  += (($i10 + $i11) / $sec)
      $del += (($i26 + $i27) / $sec)
      $lost   = $lost   + [int]$w.events_lost
      $rtlost = $rtlost + [int]$w.rt_buffers_lost
    }
    if ($per.Count   -gt 0) { $row['h_per_sec']            = [math]::Round((($per   | Measure-Object -Average).Average), 1) }
    if ($actor.Count -gt 0) { $row['h_actor_cand_per_s']   = [math]::Round((($actor | Measure-Object -Average).Average), 1) }
    if ($fn.Count    -gt 0) { $row['h_fn_per_s']           = [math]::Round((($fn    | Measure-Object -Average).Average), 1) }
    if ($del.Count   -gt 0) { $row['h_del_per_s']          = [math]::Round((($del   | Measure-Object -Average).Average), 1) }
    if ($us.Count    -gt 0) { $row['h_us_per_event']       = [math]::Round((($us    | Measure-Object -Average).Average), 3) }
    if ($cbus.Count  -gt 0) { $row['h_cb_us_per_event']    = [math]::Round((($cbus  | Measure-Object -Average).Average), 3) }
    if ($hcpu.Count  -gt 0) { $row['h_cpu_pct_one_core']   = [math]::Round((($hcpu  | Measure-Object -Average).Average), 2) }
    $row['h_lost']    = $lost
    $row['h_rt_lost'] = $rtlost
  }
  if ($boxSamples.Count -gt 0) {
    $row['box_cpu_pct'] = [math]::Round((($boxSamples | Measure-Object -Average).Average), 1)
  }
  $row['agent_sessions'] = AgentEtwSessions
  $row['note'] = $note

  $vals = @()
  foreach ($c in $cols) { $vals += ('' + $row[$c]) }
  Add-Content -LiteralPath $rowsPath -Value ($vals -join "`t") -Encoding $ResultEnc
  Log ("row level={0} iv={1}s agent={2}ms/s ({3}% core, {4}% box) agent_cand={5}/s harness={6}/s actor={7}/s fn={8}/s us_ev={9} box={10}% gen={11}ms pids_stable={12} note={13}" -f `
       $row['level'], $row['interval_s'], $row['agent_cpu_ms_per_s'], $row['agent_pct_one_core'],
       $row['agent_pct_box'], $row['agent_cand_per_s'], $row['h_per_sec'], $row['h_actor_cand_per_s'],
       $row['h_fn_per_s'], $row['h_us_per_event'], $row['box_cpu_pct'], $row['gen_cpu_ms'],
       $row['pids_stable'], $row['note'])
}

Sweep 'final'
Log ("leftover_harness_sessions={0} (expect 0) agent_sessions={1} (expect 9)" -f (LeftoverSessions), (AgentEtwSessions))
Log ("rows at {0}" -f $rowsPath)

Emit
exit 0
