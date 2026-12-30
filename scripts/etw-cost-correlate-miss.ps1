# etw-cost-correlate-miss.ps1
#
# Order 17 (section 16-9): why does ...\channels\health\respondent-N still miss?
#
# 16-5-1 established what it is NOT: event 26 (DeletePath) IS emitted for that
# path with the real actor (pid 4860), so this is not the 12-5 ceiling
# (delete-on-close and `cmd /c del` emit neither 26 nor 27, and 11's pid is 4).
# And the key is inside a watched root (op_out_root was 0). So the record should
# be on the shelf when ReadDirectoryChangesW asks for it.
#
# What 16-5-1 says is missing: **the two sides were never captured in the same
# window.** The miss samples were at 02:19 and the ETW dump at 02:31, so the
# agent's "I asked for key K and did not find it" could not be lined up against
# "what ETW delivered for K, and when". This does that.
#
# Both sides, one window:
#   * the harness with -dump health, so every event under channels\health is
#     printed with its id, pid and timestamp
#   * the agent's own op-miss samples (noteFileOpMiss logs lookup_key), filtered
#     to the window
# then grouped by the trailing -N so one cycle can be read end to end.
#
# Read-only: nothing is swapped, no marker is written, the agent body is the
# released one. ASCII only (AWS CLI decodes the paramfile as cp932). Report
# comes back base64.
#
# ---- * what the ETW timestamp IS, and what it is not -----------------------
# The utc printed for each row is e.System.TimeCreated.SystemTime, which the etw
# package fills from the EVENT_HEADER timestamp: **when the kernel generated the
# event**, NOT when a consumer's callback received it. Real-time sessions are
# buffered (this one sets FlushTimer = 1 second), so arrival can trail creation
# by about that much. And this harness runs its OWN session, so even its receipt
# would not prove the agent's.
#
# **So these timestamps cannot rule out late delivery to the agent.** Section 17
# first concluded that they could, and was wrong; what settles it is the agent's
# own recorded_later / lag_ms follow-up (noteFileOpMiss), read by
# scripts/etw-cost-read-attribution.ps1.
#
# ---- what the sampler's throttle means for this -----------------------------
# noteFileOpMiss is throttled (a 1-minute time gate plus a 50-count gate), so
# NOT every miss is sampled -- expect roughly one sample per minute. A 240 s
# window therefore yields a handful of correlatable cycles, not all of them.
# That is enough to see the mechanism, and it is stated so the absence of a
# cycle from the table is not read as "that cycle matched".
$ErrorActionPreference = 'Continue'

$Root   = 'C:\edr-etwcost'
$Exe    = Join-Path $Root 'etw-cost.exe'
$Prefix = 'EDR-EtwCost-'
$WinSec = 240
$Match  = 'health'

$report = New-Object System.Collections.Generic.List[string]
function Say([string]$s) { $report.Add($s) | Out-Null }
function Emit {
  $t = ($report -join "`n")
  Write-Output ("REPORT_B64:" + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($t)))
}

Say ("etw-cost-correlate-miss host={0} utc={1}" -f $env:COMPUTERNAME, (Get-Date).ToUniversalTime().ToString('o'))
if (-not (Test-Path -LiteralPath $Exe)) { Say ("[!] missing " + $Exe); Emit; exit 1 }

$p = Get-Process -Name 'edr-agent' -ErrorAction SilentlyContinue | Select-Object -First 1
if ($null -eq $p) { Say '[!] edr-agent is not running; there is no agent side to correlate' }
else {
  Say ("agent pid={0} sha256={1}" -f $p.Id, (Get-FileHash -LiteralPath $p.Path -Algorithm SHA256).Hash.ToLower())
  $go = Get-Command go.exe -ErrorAction SilentlyContinue
  if ($go) {
    foreach ($l in (& go.exe version -m $p.Path 2>&1)) {
      $t = "$l".Trim()
      if ($t -match 'main\.version') { Say ("  buildinfo: " + $t) }
    }
  }
}
Say ("marker present={0} (must be False: nothing is swapped)" -f `
     (Test-Path -LiteralPath 'C:\Program Files\EDR Agent\.manual-change'))

# ---- the window ---------------------------------------------------------
$t0 = (Get-Date).ToUniversalTime()
Say ""
Say ("window start={0} sec={1} dump='{2}'" -f $t0.ToString('o'), $WinSec, $Match)
$so = Join-Path $Root 'corr.json'
$se = Join-Path $Root 'corr.dump'
$h = Start-Process -FilePath $Exe -PassThru -WindowStyle Hidden `
       -RedirectStandardOutput $so -RedirectStandardError $se `
       -ArgumentList @('-mask', '0x1c90', '-sec', "$WinSec", '-tag', 'corr',
                       '-route11', '-dump', $Match, '-dumpmax', '1200')
$h.WaitForExit(($WinSec + 120) * 1000) | Out-Null
if (-not $h.HasExited) {
  Say '[!] harness did not exit; killing it (its session is swept below)'
  Stop-Process -Id $h.Id -Force -ErrorAction SilentlyContinue
}
$t1 = (Get-Date).ToUniversalTime()
Say ("window end={0}" -f $t1.ToString('o'))

# ---- the ETW side, grouped by the trailing -N ---------------------------
# The key carries the cycle number, so grouping on it lines a whole cycle up.
# * Whether the dump was TRUNCATED decides what absence can mean. dump_seen
# counts every match; -dumpmax caps what is printed. If seen > max, the rows
# this script did not get are exactly the ones it must not call missing.
$DumpMax = 1200
$dumpSeen = -1
if (Test-Path -LiteralPath $so) {
  foreach ($l in (Get-Content -LiteralPath $so -Encoding UTF8)) {
    $m = [regex]::Match("$l", '"dump_seen":\s*(\d+)')
    if ($m.Success) { $dumpSeen = [int]$m.Groups[1].Value }
  }
}
$truncated = ($dumpSeen -gt $DumpMax)
Say ("dump_seen={0} dumpmax={1} truncated={2}" -f $dumpSeen, $DumpMax, $truncated)
if ($truncated) {
  Say "[!] the dump was truncated: a cycle missing from the table below may simply be past the cap, NOT undelivered"
}

$byN = @{}
if (Test-Path -LiteralPath $se) {
  $dump = Get-Content -LiteralPath $se -Encoding UTF8 | Where-Object { $_ -like 'DUMP*' }
  Say ("dump lines = {0}" -f @($dump).Count)
  foreach ($l in $dump) {
    $f = @{}
    foreach ($kv in ("$l" -split "`t")) {
      $i = $kv.IndexOf('=')
      if ($i -gt 0) { $f[$kv.Substring(0, $i)] = $kv.Substring($i + 1) }
    }
    if (-not $f.ContainsKey('key')) { continue }
    $m = [regex]::Match($f['key'], '-(\d+)$')
    if (-not $m.Success) { continue }
    $n = $m.Groups[1].Value
    if (-not $byN.ContainsKey($n)) { $byN[$n] = New-Object System.Collections.Generic.List[object] }
    $byN[$n].Add($f) | Out-Null
  }
} else { Say ("[!] no dump output at " + $se) }

# ---- the agent side: the keys it asked for and did not find --------------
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
$log = Resolve-AgentLog
Say ("log = {0}" -f $log)
$misses = New-Object System.Collections.Generic.List[object]
if (Test-Path -LiteralPath $log) {
  foreach ($l in (Get-Content -LiteralPath $log -Tail 4000 -Encoding UTF8 |
                  Where-Object { $_ -match '"lookup_key"' -and $_ -match '"op"' })) {
    $o = $null
    try { $o = $l | ConvertFrom-Json } catch { continue }
    if (("" + $o.lookup_key) -eq '') { continue }
    $d = $null
    try {
      $d = [datetime]::Parse("" + $o.time, [Globalization.CultureInfo]::InvariantCulture,
                             [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
    } catch { continue }
    if ($d -ge $t0 -and $d -le $t1) { $misses.Add(@{ at = $d; o = $o }) | Out-Null }
  }
}
Say ("agent op-miss samples inside the window = {0} (the sampler is throttled to about one a minute, so this is not every miss)" -f $misses.Count)

# ---- the correlation ----------------------------------------------------
Say ""
Say "=== per missed key: what ETW delivered for the SAME path, and when ==="
foreach ($m in $misses) {
  $k = ("" + $m.o.lookup_key)
  Say ""
  Say ("MISS  utc={0}  op={1}  gate={2}  held={3}" -f $m.at.ToString('HH:mm:ss.ffffff'), $m.o.op, $m.o.gate, $m.o.held)
  Say ("  key = {0}" -f $k)
  # * Only keys inside the dump's filter are correlatable. Judging one outside
  # it would be judging a path this capture never looked at.
  if ($k -notlike ("*" + $Match + "*")) {
    Say ("  (outside the dump filter '{0}': not correlatable, skipped)" -f $Match)
    continue
  }
  $mm = [regex]::Match($k, '-(\d+)$')
  if (-not $mm.Success) { Say '  (no trailing number; cannot group)'; continue }
  $n = $mm.Groups[1].Value
  if (-not $byN.ContainsKey($n)) {
    Say ("  ETW: no captured event for cycle -{0} in this window" -f $n)
    if ($truncated) {
      Say "       => INCONCLUSIVE: the dump hit its cap, so this cycle may have been delivered and simply not printed"
    } else {
      Say "       => the capture holds no row for it. Still not proof of non-delivery: the dump filter, the window edges"
      Say "          and the agent's own session (a SEPARATE session from this one) can each account for it."
    }
    continue
  }
  Say ("  ETW rows for cycle -{0} ({1}):" -f $n, $byN[$n].Count)
  foreach ($f in $byN[$n]) {
    $same = ''
    if ($f['key'] -eq $k) { $same = '  <== SAME KEY' }
    Say ("    utc={0} id={1,2} pid={2,5} {3}{4}" -f $f['utc'], $f['id'], $f['pid'], $f['key'], $same)
  }
  # The decisive question: was there a 26 (or an 11) carrying exactly this key,
  # and did it arrive before the agent asked?
  $exact = @($byN[$n] | Where-Object { $_['key'] -eq $k })
  $ids = (@($exact | ForEach-Object { $_['id'] }) | Sort-Object -Unique) -join ','
  Say ("  rows with EXACTLY this key: {0} (event ids: {1})" -f $exact.Count, $ids)
  if ($exact.Count -eq 0) {
    Say "  => the capture holds rows for the cycle but none with this exact key."
    if ($truncated) {
      Say "     INCONCLUSIVE: the dump hit its cap."
    } else {
      Say "     Worth following up, but not proof: this is a different session from the agent's."
    }
  }
}

Say ""
Say "=== every cycle seen in the window (whether or not a miss was sampled) ==="
foreach ($n in ($byN.Keys | Sort-Object | Select-Object -Last 4)) {
  Say ("  -- cycle -{0} --" -f $n)
  foreach ($f in $byN[$n]) {
    Say ("    utc={0} id={1,2} pid={2,5} {3}" -f $f['utc'], $f['id'], $f['pid'], $f['key'])
  }
}

if (Test-Path -LiteralPath $so) {
  Say ""
  foreach ($l in (Get-Content -LiteralPath $so -Encoding UTF8)) {
    $t = "$l".TrimEnd()
    if ($t -match '"(delivered|op_candidates|op_in_root|op_out_root|dump_seen|events_lost|rt_buffers_lost|left_registered)"') {
      Say ("  " + $t)
    }
  }
}

Remove-Item -LiteralPath $so, $se -Force -ErrorAction SilentlyContinue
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
} else { Say 'cleanup: no EDR-EtwCost-* session registered' }
Say ("agent_etw_sessions={0} (expected 9)" -f `
     (& logman.exe query -ets 2>&1 | Select-String -SimpleMatch 'EDR-Agent-').Count)

Emit
exit 0
