# etw-cost-rate-distribution.ps1
#
# Order 25 (section 22-6): does the 2.5 s fileOpRetryWindow actually raise the
# delete/rename attribution rate on a real endpoint?
#
# ---- * why this script exists: four intervals cannot answer that ----------
#
# etw-cost-read-attribution.ps1 prints the LAST TEN tally lines
# (Select-Object -Last 10), which after a swap is about four intervals on each
# side. Measured 2026-11-10, those four gave 90.8% before and 92.3% after --
# and ONE interval of the four (77.1%, 11 missed) moved the average by more
# than the change did. Four intervals per arm is not a measurement.
#
# The log holds far more than ten: 366 tally lines were in a 9,000-line tail,
# which at the ten-minute cadence is about 61 hours. That is enough to compare
# DISTRIBUTIONS instead of handfuls.
#
# ---- * the cumulative rate is not comparable across arms -----------------
#
# The tally is cumulative FOR ONE PROCESS. So the "cumulative rate" of a body
# that has been up for 12 hours and one that has been up for 50 minutes cover
# different windows, and this endpoint's rate swings widely between windows
# (93.5 / 77.1 / 97.2 / 100.0 in four consecutive intervals). Reading
# 83.1% -> 91.8% off the two cumulative lines overstates the change by about
# 7 points. This script therefore reports INTERVAL diffs only, and pools them
# per segment rather than taking a ratio of ratios.
#
# ---- how a segment is found ----------------------------------------------
#
# A negative op_recorded diff means the counters restarted, i.e. a new process.
# Segments are split there. The script does NOT guess which body each segment
# is -- it prints the boundaries and matches them against the swap times below,
# which come from the markers this harness wrote, not from inference.
#
# Read-only. ASCII only (AWS CLI decodes the paramfile as cp932). Report comes
# back base64.
$ErrorActionPreference = 'Continue'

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
$Log = Resolve-AgentLog
# The tally is one line per ten minutes, so a large tail is cheap in lines and
# buys hours. 400k lines covered the whole retained log when measured.
$TailLines = 400000

# Known bodies, by the time they were put in place. Each entry says what the
# fileOpRetryWindow was, because that is the thing under test. Sources: the
# .manual-change markers written by scripts/agent-swap-in.ps1 and the swap-out
# reports, both quoted in sections 16-8 / 18-1 / 22 of the results document.
#
# ---- * every swap goes in here, INCLUDING the swap BACK ------------------
#
# A segment takes the newest entry at or before its start. Leave the swap-out
# off the list and the segment after it silently inherits the hand build's
# label: the first run of this script reported the post-restore segment as
# "hand build (order 25) 2.5s" when the released 1-second body had been back
# in place for ten minutes. The numbers were right and the label was a lie --
# the same mistake 16-8 records for an earlier reader.
$Bodies = @(
  @{ from = '2026-11-09T05:35:49Z'; name = 'released 1.4.39'; win = '1.0s' },
  @{ from = '2026-11-09T11:22:57Z'; name = 'hand build (order 20)'; win = '3.0s' },
  @{ from = '2026-11-09T12:24:53Z'; name = 'released 1.4.40'; win = '1.0s' },
  @{ from = '2026-11-10T00:36:30Z'; name = 'hand build (order 25)'; win = '2.5s' },
  @{ from = '2026-11-10T02:47:55Z'; name = 'released 1.4.40 (after the order-25 swap-out)'; win = '1.0s' }
)
# A segment that starts this long after the entry it matched is suspicious: a
# swap that nobody recorded could sit in between. Say so instead of asserting.
$StaleLabelHours = 2

$report = New-Object System.Collections.Generic.List[string]
function Say([string]$s) { $report.Add($s) | Out-Null }
function Emit {
  $t = ($report -join "`n")
  Write-Output ("REPORT_B64:" + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($t)))
}
# * A terminating error here must say WHERE. The first run of this script died
# with a bare "Argument types do not match" and no report at all, which costs a
# round trip to the endpoint to locate. The trap emits what has been collected
# so far plus the line, so one run is enough.
trap {
  Say ("[!] " + $_.Exception.Message)
  Say ("    at line " + $_.InvocationInfo.ScriptLineNumber + ": " + ("" + $_.InvocationInfo.Line).Trim())
  Emit
  exit 1
}

Say ("etw-cost-rate-distribution host={0} utc={1}" -f $env:COMPUTERNAME, (Get-Date).ToUniversalTime().ToString('o'))
$p = Get-Process -Name 'edr-agent' -ErrorAction SilentlyContinue | Select-Object -First 1
if ($null -ne $p) {
  Say ("running pid={0} start={1} sha256={2}" -f $p.Id, $p.StartTime.ToUniversalTime().ToString('o'),
       (Get-FileHash -LiteralPath $p.Path -Algorithm SHA256).Hash.ToLower())
}
$marker = 'C:\Program Files\EDR Agent\.manual-change'
if (Test-Path -LiteralPath $marker) {
  Say ("marker: " + (((Get-Content -LiteralPath $marker -Raw) -replace '[^\x20-\x7E]', '.').Trim()))
} else {
  Say "marker: none (the released body should be in place)"
}
Say ''
Say '* INTERVAL diffs only. The cumulative rate of two bodies that were up for'
Say '  different lengths of time is NOT a comparison -- see the header.'

if (-not (Test-Path -LiteralPath $Log)) { Say ("[!] no log at {0}" -f $Log); Emit; exit 1 }

function AsUtc([string]$s) {
  try {
    return [datetime]::Parse($s, [Globalization.CultureInfo]::InvariantCulture,
                             [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
  } catch { return $null }
}
function Pct($sorted, [double]$q) {
  $n = @($sorted).Count
  if ($n -eq 0) { return -1 }
  $i = [int][math]::Floor($q * ($n - 1))
  if ($i -lt 0) { $i = 0 }
  if ($i -ge $n) { $i = $n - 1 }
  return $sorted[$i]
}

# Selected by the ASCII JSON key, never by the Japanese message text.
$lines = Get-Content -LiteralPath $Log -Tail $TailLines -Encoding UTF8 |
         Where-Object { $_ -match '"op_recorded"' }
Say ''
Say ("tally lines in the last {0} log lines = {1}" -f $TailLines, @($lines).Count)

# ---- walk the tally, splitting at every boundary we can see ---------------
#
# ---- * a counter decrease is NOT the only boundary -----------------------
#
# The tally is emitted every ten minutes, so a restart is only visible as a
# decrease if the NEW process recorded fewer ops in its first ten minutes than
# the old one had accumulated in its whole life. A busy restart after a quiet
# old process merges the two silently: the subtraction then yields nonsense
# diffs (possibly negative) and every later interval keeps the old body's
# label -- across a swap that IS listed in $Bodies. Measured on this endpoint
# the margin is wide (11,074 accumulated vs +67..+334 per interval), but
# "wide on one endpoint" is not a boundary condition. #1838's review raised it.
#
# So three signals, any one of which starts a new segment:
#   1. op_recorded decreased              (the original one)
#   2. the line is at or after a $Bodies time we have not split on yet
#      (a swap we know about always starts a process)
#   3. the gap to the previous tally is far off the cadence
#      (the agent was down, or the tally stopped and restarted)
# and any interval with a negative component is REPORTED, not dropped.
$segments = New-Object System.Collections.Generic.List[object]
$cur = $null
$prev = $null
$anomalies = New-Object System.Collections.Generic.List[string]
# Swap times still to be honoured as boundaries, oldest first.
$pendingBoundaries = New-Object System.Collections.Generic.List[object]
foreach ($b in $Bodies) {
  $bf = AsUtc $b['from']
  if ($null -ne $bf) { $pendingBoundaries.Add($bf) | Out-Null }
}
# The tally cadence. A gap more than this much larger is treated as a break.
$CadenceMinutes = 10
$GapSlackMinutes = 8

foreach ($l in $lines) {
  $o = $null
  try { $o = $l | ConvertFrom-Json } catch { continue }
  $at = AsUtc ("" + $o.time)
  if ($null -eq $at) { continue }
  $rec = [int64]$o.op_recorded
  $m = [int64]$o.op_matched; $x = [int64]$o.op_missed; $e = [int64]$o.op_expired
  $ev = [int64]$o.op_evicted
  $ov = 0
  if ($o.PSObject.Properties.Name -contains 'deferred_overflow') { $ov = [int64]$o.deferred_overflow }

  $why = ''
  if ($null -eq $prev) {
    $why = 'first line'
  } elseif ($rec -lt $prev.rec) {
    $why = 'op_recorded decreased'
  } else {
    # A known swap time that this line is the first to sit at or after.
    $crossed = $null
    foreach ($bf in $pendingBoundaries) {
      if ($at -ge $bf -and $prev.at -lt $bf) { $crossed = $bf; break }
    }
    if ($null -ne $crossed) {
      $why = ('a recorded swap at ' + $crossed.ToString('o'))
    } else {
      $gap = ($at - $prev.at).TotalMinutes
      if ($gap -gt ($CadenceMinutes + $GapSlackMinutes)) {
        $why = ("a {0:N0} min gap in the tally (cadence is {1})" -f $gap, $CadenceMinutes)
      }
    }
  }

  if ($why -ne '') {
    $cur = @{ start = $at; rows = (New-Object System.Collections.Generic.List[object]); why = $why }
    $segments.Add($cur) | Out-Null
  } else {
    $dm = $m - $prev.m; $dx = $x - $prev.x; $de = $e - $prev.e
    if ($dm -lt 0 -or $dx -lt 0 -or $de -lt 0) {
      # A masked reset is the only way this happens. Say it; do not average it.
      $anomalies.Add(("  {0}  negative diff (matched {1}, missed {2}, expired {3}) -- a restart this walk did not see. The segment it lands in is NOT trustworthy." -f `
                      $at.ToString('o'), $dm, $dx, $de)) | Out-Null
    } else {
      $den = $dm + $dx + $de
      if ($den -gt 0) {
        $cur['rows'].Add(@{ at = $at; m = $dm; x = $dx; e = $de;
                            rate = (100.0 * $dm / $den);
                            dev = ($ev - $prev.ev); dov = ($ov - $prev.ov) }) | Out-Null
      }
    }
  }
  $prev = @{ rec = $rec; m = $m; x = $x; e = $e; ev = $ev; ov = $ov; at = $at }
}

Say ("segments (one per process) = {0}" -f $segments.Count)
if ($anomalies.Count -gt 0) {
  Say ''
  Say ("[!] {0} interval(s) had a NEGATIVE diff -- read these before the table:" -f $anomalies.Count)
  foreach ($a in $anomalies) { Say $a }
} else {
  Say '  no negative diffs: every boundary in this walk was caught'
}
Say ''
Say '--- per segment: pooled interval rate, and the spread of the intervals ---'
Say ''

foreach ($s in $segments) {
  # * NOT @($s['rows']). In Windows PowerShell 5.1, wrapping a
  # List[object] read out of a hashtable in @() throws "Argument types do not
  # match" -- measured on this endpoint and reproduced locally:
  #
  #   direct .Count / [0] / .ToArray() / [object[]] / | Measure-Object : ok
  #   @( ... )                                                         : throws
  #
  # The error names no member and no type, so it reads like a format-string
  # problem somewhere else entirely. ToArray() is the fix.
  $rows = $s['rows'].ToArray()
  # Label from the table above: the newest entry at or before this start.
  $label = 'unknown body'
  $win = '?'
  $matchedAt = $null
  foreach ($b in $Bodies) {
    $bf = AsUtc $b['from']
    if ($null -ne $bf -and $s['start'] -ge $bf.AddMinutes(-2)) {
      $label = $b['name']; $win = $b['win']; $matchedAt = $bf
    }
  }
  Say ("=== segment from {0}  ->  {1}  (fileOpRetryWindow {2}) ===" -f $s['start'].ToString('o'), $label, $win)
  Say ("  split because: {0}" -f $s['why'])
  if ($null -ne $matchedAt) {
    $gap = ($s['start'] - $matchedAt).TotalHours
    if ($gap -gt $StaleLabelHours) {
      Say ("  [!] the label comes from an entry {0:N1} h earlier. That is only right if NOTHING" -f $gap)
      Say ("      was swapped in between -- an unrecorded swap would inherit this label silently.")
    }
  }
  if ($rows.Count -eq 0) {
    Say '  no interval with any op in it'
    Say ''
    continue
  }
  $m = 0; $x = 0; $e = 0; $ev = 0; $ov = 0
  foreach ($r in $rows) { $m += $r.m; $x += $r.x; $e += $r.e; $ev += $r.dev; $ov += $r.dov }
  $den = $m + $x + $e
  $zero = @($rows | Where-Object { $_.x -eq 0 }).Count
  $rates = @($rows | ForEach-Object { $_.rate } | Sort-Object)
  Say ("  intervals = {0}   span {1} .. {2}" -f $rows.Count,
       $rows[0].at.ToString('o'), $rows[$rows.Count - 1].at.ToString('o'))
  Say ("  pooled: matched={0} missed={1} expired={2} -> rate {3:N1}%  (missed {4:N1}%)" -f `
       $m, $x, $e, (100.0 * $m / $den), (100.0 * $x / $den))
  Say ("  interval rate: min {0:N1}  p10 {1:N1}  median {2:N1}  p90 {3:N1}  max {4:N1}" -f `
       $rates[0], (Pct $rates 0.10), (Pct $rates 0.50), (Pct $rates 0.90), $rates[$rates.Count - 1])
  Say ("  intervals with op_missed = 0 : {0} / {1}" -f $zero, $rows.Count)
  Say ("  op_evicted {0}   deferred_overflow {1}   (both must be 0, or the rate is about the shelf, not the window)" -f $ev, $ov)
  Say ''
}

Say '--- how to read this ---'
Say '  * Compare POOLED rates between segments with similar interval counts,'
Say '    and look at the spread: this endpoint swings by 20 points between'
Say '    consecutive intervals, so a few points of difference between two'
Say '    short segments is noise.'
Say '  * "intervals with op_missed = 0" is the sharper signal: the window can'
Say '    only help the ops whose record arrives late, and when it covers them'
Say '    the interval goes to zero misses rather than to a higher percentage.'
Say '  * A segment labelled "unknown body" started at a time this script has'
Say '    no marker for. Do not assign it a window.'

Emit
exit 0
