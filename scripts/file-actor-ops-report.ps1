# Collect the Windows file-actor attribution numbers from a verification endpoint.
#
# Run this ON the endpoint (normally sent there by deploy/scripts/ssm-run-ps.sh).
# It prints ONE line: "REPORT_B64:<base64 of the UTF-8 report>". The sender
# decodes it. Errors are printed as plain ASCII and exit non-zero.
#
# WHY base64, and why is this file ASCII-only
# -------------------------------------------
# Two independent encoding traps, both hit for real:
#
#   1. The AWS CLI decodes the request paramfile as cp932, so ANY non-ASCII
#      byte in this script makes send-command fail with
#      "text contents could not be decoded". Hence: no Japanese in this file,
#      not even in comments.
#   2. The agent log lines ARE Japanese (UTF-8). Printing them raw makes the
#      AWS CLI fail to render the output (PYTHONIOENCODING does not help).
#      Hence: the whole report goes out as base64.
#
# So every line is SELECTED BY ITS ASCII JSON KEYS, never by its Japanese
# message text:
#
#   op_recorded     -> the 10-minute attribution tally (also diffed per interval;
#                      that is where op_matched_late / op_matched is readable)
#   recorded_later  -> "did the record arrive afterwards" sample (+ op = ops side)
#   lookup_key      -> miss sample (+ op = ops side, no op = creates side)
#   evicted_total   -> shelf-full warning
#   [file-stats]    -> per-action generation counts at the sensor boundary
#
# See docs/results/live-20261008-windows-file-actor-shelf-overflow.md section 7
# for what the numbers mean and how to read them.

[CmdletBinding()]
param(
    # Full path to agent.log. Default: resolved from the service registration.
    [string]$LogPath = '',
    # How many raw sample lines to include per kind (keep the output small:
    # SSM truncates stdout at 24,000 characters).
    [int]$RawSamples = 8,
    # The agent's count gate for miss samples (fileOpMissSampleEveryN in
    # agent/internal/platform/windows/file_actor_ops.go). Used only to warn when
    # the steady beat alone is fast enough to open it; keep the two in step.
    [int]$CountGateN = 50,
    # A count-gate interval is called a BURST when its miss rate is at least
    # this many times the steady baseline (the median rate of time-gate samples).
    [double]$BurstFactor = 5,
    # How many of the most recent 10-minute intervals to print as DIFFS.
    #
    # Every counter in the tally line is cumulative for the life of the process,
    # so the last line alone answers "how was it since the agent started" --
    # which is the wrong question whenever the window contains both quiet hours
    # and a burst: the quiet hours dilute the burst away. The ratio you usually
    # want (op_matched_late / op_matched, i.e. what deferring delete/rename
    # actually buys) only shows up per interval. 0 turns the section off.
    [int]$Intervals = 24
)

$ErrorActionPreference = 'Stop'

function Resolve-AgentLog {
    # Take the real install path from the service registration. Do not guess:
    # endpoints carry traces of installers with different layouts, so there can
    # be more than one logs\ directory.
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
                # !! The exe directory is NOT always the log's parent. The real
                #   installer (deploy/install/install.ps1) puts the exe in
                #   <InstallDir>\bin and the log in <InstallDir>\logs, so
                #   "<dir>\logs" alone always misses and we fall through to the
                #   hard-coded path -- which exits 2 on such an endpoint. That
                #   is the very "different layouts" case this function exists
                #   for. Try the layouts we actually ship, nearest first.
                $parent = Split-Path -Parent $dir
                $tries = @(
                    (Join-Path $dir 'logs\agent.log')          # exe and logs side by side
                )
                if ($parent) {
                    # exe in <root>\bin, logs in <root>\logs (install.ps1)
                    $tries += (Join-Path $parent 'logs\agent.log')
                }
                foreach ($candidate in $tries) {
                    if (Test-Path -LiteralPath $candidate) { return $candidate }
                }
            }
        }
    } catch { }
    return 'C:\Program Files\EDR Agent\logs\agent.log'
}

function Get-JsonTime([string]$line) {
    # Cheap extraction so we do not parse every line as JSON.
    if ($line -match '"time"\s*:\s*"([^"]+)"') { return $Matches[1] }
    return ''
}

function Median([double[]]$values) {
    if ($values.Count -eq 0) { return 'n/a' }
    $s = $values | Sort-Object
    $n = $s.Count
    if ($n % 2 -eq 1) { return [string]$s[[int](($n - 1) / 2)] }
    return [string](($s[$n / 2 - 1] + $s[$n / 2]) / 2)
}

# Numeric median (Median above returns a display string). Callers pass a
# non-empty array.
function MedianNum([double[]]$values) {
    $s = @($values | Sort-Object)
    $n = $s.Count
    if ($n % 2 -eq 1) { return [double]$s[[int](($n - 1) / 2)] }
    return [double](($s[$n / 2 - 1] + $s[$n / 2]) / 2)
}

if (-not $LogPath) { $LogPath = Resolve-AgentLog }

if (-not (Test-Path -LiteralPath $LogPath)) {
    Write-Output ("ERROR: log not found: " + $LogPath)
    exit 2
}

# PS 5.1 defaults to ANSI. Without -Encoding UTF8 the Japanese lines come back
# mangled, and base64 of mangled text is worse than useless.
$lines = @(Get-Content -LiteralPath $LogPath -Encoding UTF8)

$out = New-Object System.Text.StringBuilder
function Emit([string]$s) { [void]$out.AppendLine($s) }

Emit ("host=" + $env:COMPUTERNAME)
Emit ("log=" + $LogPath)
Emit ("lines=" + $lines.Count)

# Never trust LastWriteTime on a log that is held open: the directory entry is
# updated lazily and has been observed two days stale. Measure the period from
# the "time" field of the first and last lines that carry one.
$firstTime = ''
foreach ($l in $lines) { $t = Get-JsonTime $l; if ($t) { $firstTime = $t; break } }
$lastTime = ''
for ($i = $lines.Count - 1; $i -ge 0; $i--) { $t = Get-JsonTime $lines[$i]; if ($t) { $lastTime = $t; break } }
Emit ("period_first=" + $firstTime)
Emit ("period_last=" + $lastTime)

#   !! The version comes from the exe ON DISK, which is NOT what produced the
#   log lines below. A hand swap (docs 10-5-2, 13-5 #3) replaces the file
#   minutes before the new process emits its first 10-minute tally, so for
#   that gap the report carries a NEW version string next to OLD counters.
#   Hence $ExeMarkers: ask the on-disk exe which counters it can even emit, so
#   the interval section can tell "this build has no such counter" apart from
#   "this build has it but has not written a line yet". Without that, the
#   section asserted the first from the last line alone and was wrong for
#   10 minutes after every swap (measured 2026-11-23T13:32Z on ENDPOINT-01: the
#   running build carried op_overflow_sampled, all 902 stats lines predated it,
#   and the report printed "build predates the 13-5 #3 instrument").
$ExePath = ''
$ExeMarkers = @{}
try {
    # Same layout trap as Resolve-AgentLog: the exe may sit in <root> or in
    # <root>\bin. Looking only in <root> silently drops the version line, and
    # the version is how you tell whether an endpoint predates a field.
    $root = Split-Path -Parent (Split-Path -Parent $LogPath)
    foreach ($exe in @((Join-Path $root 'edr-agent.exe'),
                       (Join-Path $root 'bin\edr-agent.exe'))) {
        if (Test-Path -LiteralPath $exe) {
            $ExePath = $exe
            # Its own try: a build that cannot answer --version must NOT cost us
            # the marker probe below, which is what the interval section reads.
            try { Emit ("agent_version=" + ((& $exe --version 2>$null) -join ' ')) } catch { }
            break
        }
    }
    if ($ExePath) {
        # The slog key is a literal in the binary, so its presence answers
        # "can this build emit the counter at all" without waiting 10 minutes.
        foreach ($k in @('op_matched_late', 'op_overflow_sampled')) {
            $null = & findstr.exe /C:"$k" "$ExePath" 2>$null
            $ExeMarkers[$k] = ($LASTEXITCODE -eq 0)
        }
        Emit ("exe_can_emit=" + (($ExeMarkers.Keys | Sort-Object |
            ForEach-Object { $_ + ':' + $(if ($ExeMarkers[$_]) { 'yes' } else { 'no' }) }) -join ' '))
    }
} catch { }

# --- 1. the attribution tally (10-minute interval) ---------------------------
#
# Selected by "op_recorded". The LAST line is the 24h cumulative state, because
# every counter is monotonic for the life of the process. A restart resets them,
# so the count of these lines also tells you whether the process stayed up.
$stats = @($lines | Where-Object { $_ -like '*"op_recorded"*' })
Emit ""
Emit ("stats_lines=" + $stats.Count + "  (10 min apart; a drop in the counters means the agent restarted)")
if ($stats.Count -gt 0) {
    Emit ("stats_first=" + $stats[0])
    Emit ("stats_last=" + $stats[$stats.Count - 1])
} else {
    Emit "stats_last=NONE -- this build predates op_expired (PR #1462). Deploy a newer agent."
}

# --- 2. "did the record arrive afterwards" -- THE DECIDING NUMBER ------------
#
# recorded_later=true  -> ETW just arrives late; widening fileOpRetryWindow helps
# recorded_later=false -> ETW never carries that operation; structural ceiling
#
# The creates side logs the same shape WITHOUT an "op" field, so require both.
$late = @($lines | Where-Object { $_ -like '*"recorded_later"*' -and $_ -like '*"op"*' })
Emit ""
Emit ("late_check_samples=" + $late.Count)

$agg = @{}
foreach ($l in $late) {
    try { $o = $l | ConvertFrom-Json } catch { continue }
    $op = [string]$o.op
    if (-not $op) { $op = 'unknown' }
    if (-not $agg.ContainsKey($op)) { $agg[$op] = @{ t = 0; f = 0; lags = New-Object System.Collections.ArrayList } }
    if ($o.recorded_later) {
        $agg[$op].t++
        [void]$agg[$op].lags.Add([double]$o.lag_ms)
    } else {
        $agg[$op].f++
    }
}
foreach ($op in ($agg.Keys | Sort-Object)) {
    $a = $agg[$op]
    $total = $a.t + $a.f
    $pct = if ($total -gt 0) { [math]::Round(100.0 * $a.t / $total, 1) } else { 0 }
    $lags = @($a.lags.ToArray())
    $max = if ($lags.Count -gt 0) { ($lags | Measure-Object -Maximum).Maximum } else { 'n/a' }
    Emit ("late_" + $op + ": later_true=" + $a.t + " later_false=" + $a.f +
          " true_pct=" + $pct + " lag_ms_median=" + (Median $lags) + " lag_ms_max=" + $max)
}
foreach ($l in ($late | Select-Object -Last $RawSamples)) { Emit ("late_raw=" + $l) }

# --- 3. miss samples (ops side) ---------------------------------------------
#
# nt_converted=false would mean the lookup key stayed a DOS path and can never
# match the NT-path shelf. It is the trap the creates side fell into.
$miss = @($lines | Where-Object { $_ -like '*"lookup_key"*' -and $_ -like '*"op"*' -and $_ -notlike '*"recorded_later"*' })
$notConverted = @($miss | Where-Object { $_ -like '*"nt_converted":false*' }).Count
Emit ""
Emit ("miss_samples=" + $miss.Count + " nt_converted_false=" + $notConverted)

# Which gate opened each sample, and was it a burst.
#
# The agent names the gate itself ("gate": first / time / count) and the time
# since the previous sample ("since_last_ms"). The step in missed_total between
# consecutive samples is the number of misses in that interval, so
#
#   rate (misses/min) = step / (since_last_ms / 60000)
#
# Do NOT read "count gate" as "burst". The count gate opens once 50 misses have
# PILED UP, so on an endpoint whose steady beat exceeds 50/min it opens on the
# steady beat alone (1 miss/s with no burst at all gave a count-gate sample
# every 50 s). And after a burst smaller than 50 the time gate opens with a
# step above 50. An earlier version of this block classified by "step >= 50"
# and was wrong both ways.
#
# So: the time-gate samples give the steady baseline rate, and a count-gate
# interval is a BURST only when its rate is >= BurstFactor x that baseline.
#
# A restart resets missed_total; a step <= 0 marks one and is skipped.
$samples = New-Object System.Collections.ArrayList
foreach ($l in $miss) {
    try { $o = $l | ConvertFrom-Json } catch { continue }
    if ($null -eq $o.missed_total) { continue }
    [void]$samples.Add($o)
}
$hasGate = @($samples | Where-Object { $null -ne $_.gate }).Count -gt 0
if ($samples.Count -ge 2 -and $hasGate) {
    $arr = @($samples.ToArray())
    $gateCount = @{ first = 0; time = 0; count = 0 }
    $timeRates = New-Object System.Collections.ArrayList
    $countRates = New-Object System.Collections.ArrayList
    for ($i = 0; $i -lt $arr.Count; $i++) {
        $g = [string]$arr[$i].gate
        if ($gateCount.ContainsKey($g)) { $gateCount[$g]++ }
        if ($i -eq 0) { continue }
        $step = [long]$arr[$i].missed_total - [long]$arr[$i - 1].missed_total
        $ms = [double]$arr[$i].since_last_ms
        if ($step -le 0 -or $ms -le 0) { continue }
        $rate = $step / ($ms / 60000.0)
        if ($g -eq 'time') { [void]$timeRates.Add($rate) }
        elseif ($g -eq 'count') { [void]$countRates.Add($rate) }
    }
    $tr = @($timeRates.ToArray())
    $cr = @($countRates.ToArray())
    Emit ("miss_sample_gates: first=" + $gateCount['first'] + " time=" + $gateCount['time'] +
          " count=" + $gateCount['count'])
    $baseline = if ($tr.Count -gt 0) { MedianNum $tr } else { $null }
    $crMax = if ($cr.Count -gt 0) { [math]::Round(($cr | Measure-Object -Maximum).Maximum, 1) } else { 'n/a' }
    Emit ("miss_rate_per_min: steady_baseline(time gate median)=" +
          $(if ($null -ne $baseline) { [math]::Round($baseline, 1) } else { 'n/a' }) +
          " count_gate_median=" + $(if ($cr.Count -gt 0) { [math]::Round((MedianNum $cr), 1) } else { 'n/a' }) +
          " count_gate_max=" + $crMax)
    if ($null -ne $baseline -and $baseline -gt 0) {
        $burst = @($cr | Where-Object { $_ -ge $BurstFactor * $baseline }).Count
        Emit ("miss_bursts: " + $burst + " of " + $cr.Count + " count-gate intervals ran at >= " +
              $BurstFactor + "x the steady baseline")
    } else {
        Emit "miss_bursts=n/a (no time-gate sample to give a steady baseline)"
        if ($cr.Count -gt 0) {
            Emit ("  NOTE: every interval reached " + $CountGateN + " misses within a minute, so the" +
                  " steady beat itself is >= " + $CountGateN + "/min. Count-gate samples here are NOT" +
                  " bursts by themselves; read count_gate_median as the steady rate.")
        }
    }
    if ($null -ne $baseline -and $baseline -ge $CountGateN) {
        Emit ("  NOTE: the steady baseline is >= " + $CountGateN + "/min, so the count gate" +
              " opens on the steady beat too. Count-gate samples here are NOT bursts by themselves.")
    }
} elseif ($samples.Count -gt 0 -and -not $hasGate) {
    Emit "miss_sample_gates=n/a (no gate field: the agent predates the gate/since_last_ms fields)"
} elseif ($samples.Count -gt 0) {
    # !! Do NOT say "predates" here. The gate field IS present; there is simply
    #   one sample, so there is no interval to measure. Blaming the agent
    #   version would send someone to redeploy for nothing.
    Emit ("miss_sample_gates=n/a (only " + $samples.Count +
          " sample: need at least 2 to measure an interval)")
}
foreach ($l in ($miss | Select-Object -Last $RawSamples)) { Emit ("miss_raw=" + $l) }

# --- 4. RDCW-side generation counts (cross-check) ---------------------------
#
# op_matched + op_expired + op_missed should line up with the delete/rename
# generation counts here. A gap means a path that is still counted nowhere.
$fs = @($lines | Where-Object { $_.Contains('[file-stats]') })
Emit ""
Emit ("file_stats_lines=" + $fs.Count)
if ($fs.Count -gt 0) { Emit ("file_stats_last=" + $fs[$fs.Count - 1]) }

# --- 5. shelf-full warning (creates side; context only) ---------------------
#
# Since PR #1462 this carries evicted_in_window / window_ms, so one line gives
# the record rate R and the shelf depth 4096/R.
$ev = @($lines | Where-Object { $_ -like '*"evicted_total"*' })
Emit ""
Emit ("evict_lines=" + $ev.Count)
if ($ev.Count -gt 0) {
    Emit ("evict_first=" + $ev[0])
    Emit ("evict_last=" + $ev[$ev.Count - 1])
}

# --- 6. per-interval DIFFS of the tally (read this, not the cumulative line) --
#
# See the -Intervals comment for why. Two things to know when reading it:
#
#   - op_ml is op_matched_late (PR #1759), the part of op_matched that was
#     attributed only AFTER waiting in the deferred queue. It is an INNER count:
#     op_matched - op_matched_late is what matched at notification time. A build
#     older than #1759 has no such field; the column then prints "n/a", which is
#     NOT the same as 0.
#   - a RESTART resets every counter, so a negative step is not a measurement.
#     Those intervals are printed as RESTART and carry no numbers. The check
#     covers every counter printed, but it can only see a reset that pushed one
#     of them DOWN: a restart whose new process happens to pass the old values
#     on all of them within the same 10 minutes is invisible here. stats_lines
#     above, and the process start time, are what tell you a restart happened.
if ($Intervals -gt 0 -and $stats.Count -ge 2) {
    # One [file-stats] line per tally line: the generation counts at the sensor
    # boundary, so delete/rename volume can be put beside the attribution.
    $fsParsed = New-Object System.Collections.ArrayList
    foreach ($l in $fs) {
        $t = Get-JsonTime $l
        if (-not $t) { continue }
        try { $o = $l | ConvertFrom-Json } catch { continue }
        [void]$fsParsed.Add(@{ t = [datetime]::Parse($t).ToUniversalTime(); o = $o })
    }

    function FsPair($o, [string]$action) {
        # The agent logs [2]uint64{Generated, Dropped}, which ConvertFrom-Json
        # gives back as a 2-element array.
        if ($null -eq $o) { return $null }
        $v = $o.$action
        if ($null -eq $v) { return $null }
        return @([long]$v[0], [long]$v[1])
    }

    function FsAt([datetime]$when) {
        # The newest [file-stats] line at or before $when. The two reporters run
        # on separate tickers, so they are never exactly aligned.
        $best = $null
        foreach ($e in $fsParsed) { if ($e.t -le $when) { $best = $e.o } else { break } }
        return $best
    }

    $parsed = New-Object System.Collections.ArrayList
    foreach ($l in $stats) {
        $t = Get-JsonTime $l
        if (-not $t) { continue }
        try { $o = $l | ConvertFrom-Json } catch { continue }
        [void]$parsed.Add(@{ t = [datetime]::Parse($t).ToUniversalTime(); o = $o })
    }
    $arr = @($parsed.ToArray())

    # !! "The newest line lacks the key" has THREE causes, and only one of them
    #   is "the build predates the counter". Reading the last line alone and
    #   printing that one conclusion is how this section lied for 10 minutes
    #   after every hand swap (see $ExeMarkers above for the measurement).
    #
    #     key in the newest line            -> present
    #     key in NO line, exe cannot emit   -> the build predates it ('n/a')
    #     key in NO line, exe CAN emit      -> the swapped-in build has not
    #                                          written its first 10-minute line
    #                                          yet. UNKNOWN, not 'n/a'
    #     key in an older line but not the  -> running build is OLDER than one
    #     newest                               that ran before (a downgrade)
    #
    #   The exe is the on-disk file, so the third case also covers "someone
    #   swapped the body while this report was being read".
    function Describe-Counter([object[]]$rows, [string]$key, [string]$exeKey, [string]$predates) {
        $inLast = $null -ne $rows[$rows.Count - 1].o.$key
        if ($inLast) { return 'present' }
        $inAny = $false
        foreach ($r in $rows) { if ($null -ne $r.o.$key) { $inAny = $true; break } }
        if ($inAny) {
            return ("ABSENT from the newest line but present in an older one -- " +
                    "the running build is older than one that ran before (downgrade). 'n/a', not 0")
        }
        if ($ExeMarkers.ContainsKey($exeKey) -and $ExeMarkers[$exeKey]) {
            return ("UNKNOWN -- the exe ON DISK can emit it but no stats line carries it yet " +
                    "(swapped in under 10 min ago? newest line " +
                    $rows[$rows.Count - 1].t.ToString('yyyy-MM-ddTHH:mm:ssZ') +
                    "). Wait for the next 10-minute line; this is NOT 'the build predates it'")
        }
        return ("ABSENT (" + $predates + " -- 'n/a', not 0)")
    }

    Emit ""
    Emit ("interval_diffs: last " + [Math]::Min($Intervals, $arr.Count - 1) + " of " +
          ($arr.Count - 1) + " intervals; op_matched_late " +
          (Describe-Counter $arr 'op_matched_late' 'op_matched_late' 'build predates PR #1759') +
          "; op_overflow* " +
          (Describe-Counter $arr 'op_overflow' 'op_overflow_sampled' 'build predates the 13-5 #3 instrument'))
    # Every column, as label -> JSON key, in print order ('|' is the separator
    # between the ops counters and the creates counters, not a key).
    #
    # !! The restart check walks THIS SAME LIST, not a hand-picked pair of
    #   counters. A restarted process can out-run the one before it on
    #   op_recorded and recorded within the same 10 minutes while any other
    #   counter is still below its old value; checking only those two let the
    #   interval through and printed the gap as a measurement, negative steps
    #   ("op_m=+-70") included. Any counter going backwards is a reset.
    $cols = @(
        @('op_rec',   'op_recorded'),
        @('op_m',     'op_matched'),
        @('op_ml',    'op_matched_late'),
        @('op_miss',  'op_missed'),
        @('op_exp',   'op_expired'),
        @('op_evict', 'op_evicted'),
        @('dovf',     'deferred_overflow'),
        # The deferred-queue overflow instrument (PR for doc 13-5 #3). Three
        # columns, read together:
        #   op_ovf    ops-side overflows (the population)
        #   op_ovfs   of those, how many were sampled (the denominator)
        #   op_ovfr   of the samples, how many had a record by the deadline
        #             (the numerator = "would have matched had it waited")
        #
        # !! Do NOT divide op_ovfr by 'dovf' -- that counter is creates+ops
        #    added together. op_ovf is the ops-only population.
        # !! op_ovfr/op_ovfs is a LOWER bound (the shelf is read once, at the
        #    deadline), so a near-zero ratio does not prove the cap is
        #    irrelevant. Check op_evict is +0 for the same interval.
        @('op_ovf',   'op_overflow'),
        @('op_ovfs',  'op_overflow_sampled'),
        @('op_ovfr',  'op_overflow_recorded'),
        @('|',        ''),
        @('cr_rec',   'recorded'),
        @('cr_m',     'matched'),
        @('cr_ml',    'matched_late'),
        @('cr_miss',  'missed'),
        @('cr_evict', 'evicted')
    )

    $start = [Math]::Max(1, $arr.Count - $Intervals)
    for ($i = $start; $i -lt $arr.Count; $i++) {
        $a = $arr[$i - 1].o
        $b = $arr[$i].o
        $dt = [int]($arr[$i].t - $arr[$i - 1].t).TotalSeconds
        $stamp = $arr[$i].t.ToString('MM-ddTHH:mm:ssZ')

        $parts = New-Object System.Collections.ArrayList
        $reset = ''
        foreach ($c in $cols) {
            $label, $k = $c[0], $c[1]
            if (-not $k) { [void]$parts.Add($label); continue }
            # A field the build does not emit is 'n/a', never 0, and it cannot
            # take part in the reset check either.
            if ($null -eq $a.$k -or $null -eq $b.$k) { [void]$parts.Add($label + '=n/a'); continue }
            $step = [long]$b.$k - [long]$a.$k
            if ($step -lt 0) { $reset = $k; break }
            [void]$parts.Add($label + '=+' + $step)
        }
        if ($reset) {
            Emit ("iv " + $stamp + " dt=" + $dt + "s RESTART (" + $reset +
                  " went backwards; no numbers for this interval)")
            continue
        }
        $line = ("iv " + $stamp + " dt=" + $dt + "s " + ($parts -join ' '))
        $fa = FsAt $arr[$i - 1].t
        $fb = FsAt $arr[$i].t
        foreach ($action in @('delete', 'rename')) {
            $pa = FsPair $fa $action
            $pb = FsPair $fb $action
            if ($null -eq $pa -or $null -eq $pb -or $pb[0] -lt $pa[0]) {
                $line += (" " + $action + "=n/a")
            } else {
                $line += (" " + $action + "=+" + ($pb[0] - $pa[0]) + "/+" + ($pb[1] - $pa[1]))
            }
        }
        Emit $line
    }
    # Parentheses matter: "Emit 'a' + 'b'" parses as Emit 'a' followed by a bare
    # expression, so the second half lands on stdout OUTSIDE the base64 payload.
    Emit ("  (op_m/op_ml are per-interval steps; op_ml is the INNER part of op_m." +
          " delete/rename are generated/dropped at the sensor boundary.)")
}

$bytes = [Text.Encoding]::UTF8.GetBytes($out.ToString())
Write-Output ("REPORT_B64:" + [Convert]::ToBase64String($bytes))
