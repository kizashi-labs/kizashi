# probe-filename-cost-collect.ps1
#
# Read back what probe-filename-cost-install.ps1's sampler has accumulated:
# per-window FILENAME(0x10) and agent-mask(0x1c80) rates in the SAME window, the
# distribution of the ratio, and the path families behind the loudest windows.
#
# Send with: deploy/scripts/ssm-run-ps.sh <instance-id> scripts/probe-filename-cost-collect.ps1
# ASCII only. Report comes back base64. Aggregation happens HERE, on the endpoint,
# because SSM truncates stdout at 24,000 characters and 100+ raw window rows plus
# their families do not fit.
#
# Takes nothing down and starts nothing: safe to run as often as wanted.

$ErrorActionPreference = 'Continue'

$Root = 'C:\ProgramData\edr-fncost'
$win  = Join-Path $Root 'windows.tsv'
$fams = Join-Path $Root 'families.tsv'
$logf = Join-Path $Root 'log.txt'

$report = New-Object System.Collections.Generic.List[string]
function Say([string]$s) { $report.Add($s) | Out-Null }

Say "probe-filename-cost-collect"
Say ("host={0} utc={1}" -f $env:COMPUTERNAME, (Get-Date).ToUniversalTime().ToString('o'))

$q = & schtasks.exe /query /tn 'EDR-FilenameCost-Sampler' /fo LIST 2>&1
$alive = ($LASTEXITCODE -eq 0)
Say ("sampler_task_present={0}" -f $alive)
if ($alive) {
  foreach ($l in $q) { if ("$l" -match '^(Status|Next Run Time|Last Run Time|Last Result)') { Say ("  " + "$l".Trim()) } }
}
$dl = Join-Path $Root 'deadline.txt'
if (Test-Path -LiteralPath $dl) { Say ("deadline=" + (Get-Content -LiteralPath $dl -Raw).Trim()) }

if (-not (Test-Path -LiteralPath $win)) {
  Say "[!] no windows.tsv -- the sampler has not completed a single window"
  $text = ($report -join "`n")
  Write-Output ("REPORT_B64:" + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text)))
  exit 0
}

# UTF-8 on every read, matching what the sampler writes. Reading a path file in
# the wrong encoding is the same bug as writing it in the wrong one: distinct
# names arrive identical and the pooled counts merge rows that are not the same.
$rows = @(Import-Csv -LiteralPath $win -Delimiter "`t" -Encoding UTF8)
Say ("windows={0}" -f $rows.Count)

# Only windows where BOTH counts came back are comparable; a window missing one
# side is exactly the kind of half-measurement that left 10-7 undecided, so it is
# reported separately rather than averaged in.
$good = @($rows | Where-Object { [int]$_.nA -ge 0 -and [int]$_.nB -ge 0 -and [double]$_.secA -gt 0 })
$bad  = @($rows | Where-Object { -not ([int]$_.nA -ge 0 -and [int]$_.nB -ge 0 -and [double]$_.secA -gt 0) })
Say ("usable={0} unusable={1}" -f $good.Count, $bad.Count)
foreach ($r in ($bad | Select-Object -First 6)) {
  Say ("  unusable utc={0} nA={1} nB={2} secA={3} note={4}" -f $r.utc, $r.nA, $r.nB, $r.secA, $r.note)
}

$lostAny = @($good | Where-Object { [int]$_.lostA -gt 0 -or [int]$_.lostB -gt 0 })
Say ("windows_with_events_lost={0} (a lost count means the rate below is a FLOOR)" -f $lostAny.Count)
foreach ($r in ($lostAny | Select-Object -First 6)) {
  Say ("  lost utc={0} lostA={1} lostB={2}" -f $r.utc, $r.lostA, $r.lostB)
}
$cap = @($good | Where-Object { $_.capHit -eq 'yes' })
Say ("windows_that_hit_the_etl_cap={0}" -f $cap.Count)
$dirty = @($rows | Where-Object { $_.left -ne 'clean' })
Say ("windows_with_leftover_etw_sessions={0}" -f $dirty.Count)
foreach ($r in ($dirty | Select-Object -First 6)) { Say ("  left utc={0} {1}" -f $r.utc, $r.left) }
$ag = @($good | ForEach-Object { [int]$_.agentSessions } | Sort-Object -Unique)
Say ("agent_etw_sessions_seen={0}" -f ($ag -join ','))
# What the probe itself contributed to the keyword it is pricing (see selfC in the
# sampler). Reported, never subtracted here: the subtraction belongs in the write-up
# where the bound can be stated.
$self = @($good | ForEach-Object { [int]$_.selfC })
$selfMax = 0; $selfSum = 0
foreach ($x in $self) { $selfSum += $x; if ($x -gt $selfMax) { $selfMax = $x } }
Say ("probe_own_filename_events_per_window: max={0} total={1} (PowerShell __PSScriptPolicyTest_*)" -f $selfMax, $selfSum)

function Stat($vals, [string]$label) {
  $v = @($vals | Sort-Object)
  if ($v.Count -eq 0) { Say ("  {0}: (no data)" -f $label); return }
  function Pct($a, [double]$p) {
    $i = [int][math]::Floor(($a.Count - 1) * $p)
    return $a[$i]
  }
  $sum = 0.0; foreach ($x in $v) { $sum += $x }
  Say ("  {0,-22} n={1,-4} min={2,10:N1} median={3,10:N1} p90={4,10:N1} max={5,10:N1} mean={6,10:N1}" -f `
       $label, $v.Count, $v[0], (Pct $v 0.5), (Pct $v 0.9), $v[$v.Count - 1], ($sum / $v.Count))
}

$aPerMin = @(); $bPerMin = @(); $ratio = @()
foreach ($r in $good) {
  $sa = [double]$r.secA; $sb = [double]$r.secB
  if ($sb -le 0) { $sb = $sa }
  $a = ([double]$r.nA / $sa) * 60.0
  $b = ([double]$r.nB / $sb) * 60.0
  $aPerMin += $a; $bPerMin += $b
  if ($b -gt 0) { $ratio += (100.0 * $a / $b) }
}
Say ""
Say "--- rates, same window for both masks (events per 60s) ---"
Stat $aPerMin 'FILENAME 0x10'
Stat $bPerMin 'agent mask 0x1c80'
Stat $ratio   'FILENAME as % of agent'

$tot = 0.0; foreach ($x in $aPerMin) { $tot += $x }
$totB = 0.0; foreach ($x in $bPerMin) { $totB += $x }
if ($totB -gt 0) {
  Say ("  pooled over all usable windows: FILENAME/agent = {0:N2}%  ({1:N0} vs {2:N0} per 60s summed)" -f `
       (100.0 * $tot / $totB), $tot, $totB)
}

# The loudest windows are the whole question: 10-7 saw one at 25,466/60s and could
# not say what produced it. Print them with their families.
Say ""
Say "--- loudest 6 windows by FILENAME rate ---"
$ranked = @($good | Sort-Object { - (([double]$_.nA / [double]$_.secA) * 60.0) } | Select-Object -First 6)
foreach ($r in $ranked) {
  $a = ([double]$r.nA / [double]$r.secA) * 60.0
  $sb = [double]$r.secB; if ($sb -le 0) { $sb = [double]$r.secA }
  $b = ([double]$r.nB / $sb) * 60.0
  $pct = 'n/a'
  if ($b -gt 0) { $pct = ('{0:N1}%' -f (100.0 * $a / $b)) }
  Say ("  utc={0} FILENAME={1,9:N0}/60s agent={2,9:N0}/60s ratio={3} id10={4} id11={5} probeSelf={6} capHit={7}" -f `
       $r.utc, $a, $b, $pct, $r.id10, $r.id11, $r.selfC, $r.capHit)
}

$famRows = @()
if (Test-Path -LiteralPath $fams) {
  $famRows = @(Import-Csv -LiteralPath $fams -Delimiter "`t" -Encoding UTF8 -Header 'utc', 'kind', 'n', 'key')
}
Say ("family_rows={0}" -f $famRows.Count)
if ($famRows.Count -gt 0) {
  Say ""
  Say "--- families of the loudest windows (12s sub-window, FILENAME only) ---"
  foreach ($r in ($ranked | Select-Object -First 3)) {
    Say ("  window {0}:" -f $r.utc)
    foreach ($f in @($famRows | Where-Object { $_.utc -eq $r.utc } | Sort-Object { -[int]$_.n } | Select-Object -First 8)) {
      Say ("    {0,-5} n={1,-7} {2}" -f $f.kind, $f.n, $f.key)
    }
  }
  Say ""
  Say "--- families pooled over every window (top 14 of each kind) ---"
  foreach ($kind in @('dir', 'leaf')) {
    $agg = @{}
    foreach ($f in ($famRows | Where-Object { $_.kind -eq $kind })) {
      if (-not $agg.ContainsKey($f.key)) { $agg[$f.key] = 0 }
      $agg[$f.key] = $agg[$f.key] + [int]$f.n
    }
    Say ("  [{0}]" -f $kind)
    foreach ($k in ($agg.Keys | Sort-Object { -$agg[$_] } | Select-Object -First 14)) {
      Say ("    n={0,-8} {1}" -f $agg[$k], $k)
    }
  }
}

# The last few rows verbatim. The aggregates above cannot show whether a change to
# the sampler actually took effect on the next window -- only the raw row can, and
# without it the only way to look is to tear the sampler down.
Say ""
Say "--- last 5 rows, verbatim (secC == secA marks a row taken the new way) ---"
foreach ($l in (Get-Content -LiteralPath $win -Tail 5 -Encoding UTF8)) { Say ("  " + "$l".TrimEnd()) }

# And the loud ones verbatim. The summary line above drops bytesA/bytesB and note,
# which are what say whether a loud window's number is a rate or a floor, and
# whether its families cover the whole window or only its tail.
Say ""
Say "--- loudest windows, verbatim ---"
$allRows = @(Get-Content -LiteralPath $win -Encoding UTF8)
Say ("  " + $allRows[0].TrimEnd())
foreach ($r in $ranked) {
  foreach ($l in $allRows) { if ("$l".StartsWith($r.utc + "`t")) { Say ("  " + "$l".TrimEnd()) } }
}

if (Test-Path -LiteralPath $logf) {
  Say ""
  Say "--- sampler log (tail) ---"
  foreach ($l in (Get-Content -LiteralPath $logf -Tail 15 -Encoding UTF8)) { Say ("  " + "$l".TrimEnd()) }
}

$left = & logman.exe query -ets 2>&1 | Select-String -SimpleMatch 'EDR-FNCost-'
if ($left) {
  Say "[!!] FNCost SESSIONS REGISTERED RIGHT NOW (a window may be in flight):"
  foreach ($l in $left) { Say ("     " + $l.ToString().Trim()) }
} else { Say "no EDR-FNCost-* session in logman query -ets at this instant" }
Say ("agent_etw_sessions_running_now={0}" -f (& logman.exe query -ets 2>&1 | Select-String -SimpleMatch 'EDR-Agent-').Count)

$text = ($report -join "`n")
Write-Output ("REPORT_B64:" + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text)))
exit 0
