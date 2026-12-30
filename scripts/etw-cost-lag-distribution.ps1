# etw-cost-lag-distribution.ps1
#
# Order 21 (section 18-7): how long after the miss does the record actually land?
#
# Section 18 chose a 3-second fileOpRetryWindow from FIVE lag_ms samples (89 /
# 91 / 227 / 230 / 1,227 ms). That is a range, not a distribution, and 18-5 says
# so: the production value cannot be chosen from it. The agent already logs
# lag_ms on every sampled miss (noteFileOpMiss schedules recordedAfterOp and
# logs recorded_later / lag_ms), so the distribution is already in the log and
# needs no swap -- this script only reads.
#
# ---- * the instrument is RIGHT-CENSORED at 3 seconds -----------------------
#
# recordedAfterOp is called ONCE, fileActorLateCheck (3 s) after the miss. A
# record that lands later than that is reported as recorded_later=false with no
# lag at all. So:
#
#   * the lag values below are bounded above by 3,000 ms BY CONSTRUCTION
#   * recorded_later=false does NOT mean "never arrived"; it means "had not
#     arrived within 3 s", which includes arrivals at 3.1 s and arrivals never
#   * therefore this distribution can say "the window must be at least X" and
#     can NOT say "a window of X is enough"
#
# Reading the max as if it were the worst case is the mistake this header exists
# to prevent.
#
# ---- what the numbers mean --------------------------------------------------
#
# lag_ms is measured from the MISS, and the miss is recorded at
# (RDCW notification + fileOpRetryWindow). So the arrival, measured from the
# notification, is fileOpRetryWindow + lag_ms. The window that would have caught
# it is therefore that sum -- which differs per process, because the window
# itself differs. The report states the window it is using for each bucket.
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
# How many trailing lines to scan. The follow-up lines are a couple per minute,
# so tens of thousands of lines cover many hours.
$TailLines = 120000

# Buckets, by the body that was running. The boundaries are the swap and restore
# timestamps recorded in sections 16-8 / 18-1, not guesses; each bucket also
# names the fileOpRetryWindow that body used, because lag is measured from the
# miss and the miss time depends on that window.
$Buckets = @(
  @{ name = 'released 1.4.39 (window 1s)'; from = '2026-11-09T05:35:49Z'; to = '2026-11-09T11:22:57Z'; win = 1000 },
  @{ name = 'hand build 3s window';        from = '2026-11-09T11:22:57Z'; to = '2026-11-09T12:24:53Z'; win = 3000 },
  @{ name = 'released 1.4.40 (window 1s)'; from = '2026-11-09T12:24:53Z'; to = '2099-01-01T00:00:00Z'; win = 1000 }
)

$report = New-Object System.Collections.Generic.List[string]
function Say([string]$s) { $report.Add($s) | Out-Null }
function Emit {
  $t = ($report -join "`n")
  Write-Output ("REPORT_B64:" + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($t)))
}

Say ("etw-cost-lag-distribution host={0} utc={1}" -f $env:COMPUTERNAME, (Get-Date).ToUniversalTime().ToString('o'))
$p = Get-Process -Name 'edr-agent' -ErrorAction SilentlyContinue | Select-Object -First 1
if ($null -ne $p) {
  Say ("running pid={0} start={1} sha256={2}" -f $p.Id, $p.StartTime.ToUniversalTime().ToString('o'),
       (Get-FileHash -LiteralPath $p.Path -Algorithm SHA256).Hash.ToLower())
}
Say ("marker present={0} (must be False: nothing is swapped for this read)" -f `
     (Test-Path -LiteralPath 'C:\Program Files\EDR Agent\.manual-change'))
Say ''
Say '* lag_ms is RIGHT-CENSORED at 3000 ms: recordedAfterOp looks once, 3 s after the miss.'
Say '  recorded_later=false means "had not arrived within 3 s", NOT "never arrived".'
Say '  So this bounds the needed window FROM BELOW only.'

if (-not (Test-Path -LiteralPath $Log)) { Say ("[!] no log at {0}" -f $Log); Emit; exit 1 }

function AsUtc([string]$s) {
  try {
    return [datetime]::Parse($s, [Globalization.CultureInfo]::InvariantCulture,
                             [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
  } catch { return $null }
}

# Selected by the ASCII JSON keys, never by the Japanese message text.
$lines = Get-Content -LiteralPath $Log -Tail $TailLines -Encoding UTF8 |
         Where-Object { $_ -match '"recorded_later"' -and $_ -match '"op"' }
Say ''
Say ("follow-up lines in the last {0} log lines = {1}" -f $TailLines, @($lines).Count)

$parsed = New-Object System.Collections.Generic.List[object]
foreach ($l in $lines) {
  $o = $null
  try { $o = $l | ConvertFrom-Json } catch { continue }
  $d = AsUtc ("" + $o.time)
  if ($null -eq $d) { continue }
  $parsed.Add(@{ at = $d; later = ($o.recorded_later -eq $true); lag = [int]$o.lag_ms;
                 op = ("" + $o.op); key = ("" + $o.lookup_key) }) | Out-Null
}
Say ("parsed = {0}" -f $parsed.Count)

function Pct($sorted, [double]$q) {
  $n = @($sorted).Count
  if ($n -eq 0) { return -1 }
  $i = [int][math]::Floor($q * ($n - 1))
  if ($i -lt 0) { $i = 0 }
  if ($i -ge $n) { $i = $n - 1 }
  return $sorted[$i]
}

foreach ($b in $Buckets) {
  $from = AsUtc $b['from']
  $to = AsUtc $b['to']
  $inB = @($parsed | Where-Object { $_.at -ge $from -and $_.at -lt $to })
  Say ''
  Say ("=== {0} ===" -f $b['name'])
  Say ("  window from {0} to {1}; fileOpRetryWindow = {2} ms" -f $b['from'], $b['to'], $b['win'])
  Say ("  samples = {0}" -f $inB.Count)
  if ($inB.Count -eq 0) { continue }
  $yes = @($inB | Where-Object { $_.later })
  $no = @($inB | Where-Object { -not $_.later })
  Say ("  recorded_later true = {0}   false (censored at 3000 ms) = {1}" -f $yes.Count, $no.Count)
  if ($yes.Count -eq 0) { continue }
  $lags = @($yes | ForEach-Object { $_.lag } | Sort-Object)
  Say ("  lag_ms  min={0}  p50={1}  p90={2}  p99={3}  max={4}" -f `
       $lags[0], (Pct $lags 0.50), (Pct $lags 0.90), (Pct $lags 0.99), $lags[$lags.Count - 1])
  Say ("  => arrival measured from the RDCW notification = {0} + lag, so" -f $b['win'])
  Say ("     a window of {0} ms would have caught the p90, and {1} ms the observed max" -f `
       ($b['win'] + (Pct $lags 0.90)), ($b['win'] + $lags[$lags.Count - 1]))
  if ($no.Count -gt 0) {
    Say ("     ...but {0} sample(s) were censored, so the true max is UNKNOWN and may exceed that" -f $no.Count)
  }
  # Histogram: fixed edges, so two runs can be compared by eye.
  $edges = @(50, 100, 150, 200, 300, 500, 750, 1000, 1500, 2000, 2500, 3000)
  $prev = 0
  Say '  histogram (lag_ms):'
  foreach ($e in $edges) {
    $c = @($lags | Where-Object { $_ -ge $prev -and $_ -lt $e }).Count
    if ($c -gt 0) { Say ("    {0,5}-{1,5} : {2,5}  {3}" -f $prev, $e, $c, ('#' * [math]::Min(40, $c))) }
    $prev = $e
  }
  $c = @($lags | Where-Object { $_ -ge 3000 }).Count
  if ($c -gt 0) { Say ("    {0,5}+      : {1,5}" -f 3000, $c) }
  # Which families are late, so "it is one family" or "it is general" is visible.
  $fam = @{}
  foreach ($x in $yes) {
    $k = ($x.key -replace '\d+', '#')
    $i = $k.LastIndexOf('\')
    if ($i -gt 0) { $k = $k.Substring(0, $i) + '\' + $k.Substring($i + 1) }
    if (-not $fam.ContainsKey($k)) { $fam[$k] = 0 }
    $fam[$k]++
  }
  Say '  families with a late record:'
  foreach ($k in ($fam.Keys | Sort-Object { -$fam[$_] } | Select-Object -First 5)) {
    Say ("    {0,5} x {1}" -f $fam[$k], $k)
  }
}

Emit
exit 0
