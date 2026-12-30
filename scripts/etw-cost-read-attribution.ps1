# etw-cost-read-attribution.ps1
#
# Order 14 (section 15-10): did adding FILENAME(0x10) raise the delete/rename
# attribution rate? Reads the agent's own 10-minute tally as INTERVAL DIFFS and
# prints the rate per interval, plus the accounting check 12-3 used.
#
# Run it on the endpoint (deploy/scripts/ssm-run-ps.sh <id> <this file> 420).
# It only reads. ASCII only; report comes back base64.
#
# ---- why diffs, and why both sides -----------------------------------------
#
# Every counter in the tally line is cumulative for the LIFE OF THE PROCESS, so
# the last line answers "how was it since the agent started" -- the wrong
# question whenever the window holds both quiet hours and a burst, because the
# quiet hours dilute the burst away (13-1). The rate that matters is per
# interval.
#
# The counters RESETTING is how a restart shows up: a diff across it comes out
# negative. That is not noise here, it is the marker -- the swap happened there,
# so the negative row separates "released 1.4.38" above from "hand build" below
# in one table. The script labels it instead of hiding it.
#
# ---- the accounting has to close -------------------------------------------
#
# 12-3 established op_matched + op_missed + op_expired == [file-stats] delete +
# rename, exactly (5,149 both sides, zero drift), and that is what makes the
# 48.1% a rate rather than a ratio of two unrelated numbers. Adding event 11
# puts more records on the shelf, so this re-checks the closure. **If it stops
# closing, that is itself the finding** and the rate below cannot be read.
$ErrorActionPreference = 'Continue'

$report = New-Object System.Collections.Generic.List[string]
function Say([string]$s) { $report.Add($s) | Out-Null }
function Emit {
  $t = ($report -join "`n")
  Write-Output ("REPORT_B64:" + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($t)))
}

Say ("etw-cost-read-attribution host={0} utc={1}" -f $env:COMPUTERNAME, (Get-Date).ToUniversalTime().ToString('o'))

# ---- which body is running right now ------------------------------------
$p = Get-Process -Name 'edr-agent' -ErrorAction SilentlyContinue | Select-Object -First 1
if ($null -eq $p) { Say '[!] edr-agent is not running' }
else {
  Say ("agent pid={0} start={1}" -f $p.Id, $p.StartTime.ToUniversalTime().ToString('o'))
  Say ("running sha256={0}" -f (Get-FileHash -LiteralPath $p.Path -Algorithm SHA256).Hash.ToLower())
  $go = Get-Command go.exe -ErrorAction SilentlyContinue
  if ($go) {
    foreach ($l in (& go.exe version -m $p.Path 2>&1)) {
      $t = "$l".Trim()
      if ($t -match 'main\.version') { Say ("  buildinfo: " + $t) }
    }
  }
}
$marker = 'C:\Program Files\EDR Agent\.manual-change'
if (Test-Path -LiteralPath $marker) {
  Say ("marker: " + (((Get-Content -LiteralPath $marker -Raw) -replace '[^\x20-\x7E]', '.').Trim()))
} else { Say 'marker: ABSENT' }

# ***The closure check must not straddle a restart.** Both the tally and the
# [file-stats] line are cumulative FOR ONE PROCESS, so pairing the newest of
# each without checking whose they are gives a drift that means nothing (first
# run of this script reported 18,073 against 12-3's 0, purely because the tally
# was the pre-swap process's and the [file-stats] was the post-swap one's).
$since = [datetime]'1970-01-01T00:00:00Z'
if ($null -ne $p) { $since = $p.StartTime.ToUniversalTime() }
Say ("counting only lines at or after the running process started: {0}" -f $since.ToString('o'))
function AfterStart($o) {
  if ($null -eq $o -or $null -eq $o.time) { return $false }
  $d = $null
  try {
    $d = [datetime]::Parse("" + $o.time, [Globalization.CultureInfo]::InvariantCulture,
                           [Globalization.DateTimeStyles]::RoundtripKind)
  } catch { return $false }
  return ($d.ToUniversalTime() -ge $since)
}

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
if (-not (Test-Path -LiteralPath $log)) { Say ("[!] no log at {0}" -f $log); Emit; exit 1 }

# Lines are selected by their ASCII JSON keys, never by their Japanese text.
$tail = Get-Content -LiteralPath $log -Tail 9000 -Encoding UTF8

# ---- the attribution tally ----------------------------------------------
$keys = @('op_recorded', 'op_matched', 'op_matched_late', 'op_missed', 'op_expired',
          'op_evicted', 'recorded', 'skipped', 'evicted', 'deferred_overflow')
$rows = New-Object System.Collections.Generic.List[string]
$rows.Add((@('utc') + $keys + @('rate_pct')) -join "`t") | Out-Null
$prev = $null
$lines = $tail | Where-Object { $_ -match '"op_recorded"' }
Say ""
Say ("tally lines in tail = {0}" -f @($lines).Count)
foreach ($l in @($lines | Select-Object -Last 10)) {
  $o = $null
  try { $o = $l | ConvertFrom-Json } catch { continue }
  $cur = @{}
  foreach ($k in $keys) {
    if ($o.PSObject.Properties.Name -contains $k) { $cur[$k] = [int64]$o.$k } else { $cur[$k] = -1 }
  }
  if ($null -ne $prev) {
    $d = @{}
    foreach ($k in $keys) { $d[$k] = $cur[$k] - $prev[$k] }
    # A negative op_recorded diff means the counters restarted: the swap.
    if ($d['op_recorded'] -lt 0) {
      $rows.Add(("{0}`t<<< counters reset here: the agent restarted (this is the swap) >>>" -f $o.time)) | Out-Null
    } else {
      $den = $d['op_matched'] + $d['op_missed'] + $d['op_expired']
      $rate = ''
      if ($den -gt 0) { $rate = ("{0:N1}" -f (100.0 * $d['op_matched'] / $den)) }
      $vals = @($o.time)
      foreach ($k in $keys) { $vals += ("+" + $d[$k]) }
      $vals += $rate
      $rows.Add($vals -join "`t") | Out-Null
    }
  }
  $prev = $cur
}
Say ""
Say "--- attribution tally, INTERVAL DIFFS (rate = op_matched / (matched+missed+expired)) ---"
foreach ($r in $rows) { Say $r }

# ---- the sensor-boundary counts, for the accounting check ---------------
# [file-stats] logs one attr per action as [generated, dropped].
$fsLines = $tail | Where-Object { $_ -match '\[file-stats\]' }
Say ""
Say ("[file-stats] lines in tail = {0}" -f @($fsLines).Count)
$fsRows = New-Object System.Collections.Generic.List[string]
$fsRows.Add(@('utc', 'delete_gen', 'rename_gen', 'delete_drop', 'rename_drop') -join "`t") | Out-Null
$fsPrev = $null
foreach ($l in @($fsLines | Select-Object -Last 10)) {
  $o = $null
  try { $o = $l | ConvertFrom-Json } catch { continue }
  function Pair([string]$a, [int]$i) {
    if ($o.PSObject.Properties.Name -contains $a) { return [int64]$o.$a[$i] }
    return 0
  }
  $cur = @{ dg = (Pair 'delete' 0); rg = (Pair 'rename' 0); dd = (Pair 'delete' 1); rd = (Pair 'rename' 1) }
  if ($null -ne $fsPrev) {
    if (($cur['dg'] - $fsPrev['dg']) -lt 0) {
      $fsRows.Add(("{0}`t<<< counters reset here: the agent restarted >>>" -f $o.time)) | Out-Null
    } else {
      $fsRows.Add((@($o.time,
                     ("+" + ($cur['dg'] - $fsPrev['dg'])),
                     ("+" + ($cur['rg'] - $fsPrev['rg'])),
                     ("+" + ($cur['dd'] - $fsPrev['dd'])),
                     ("+" + ($cur['rd'] - $fsPrev['rd']))) -join "`t")) | Out-Null
    }
  }
  $fsPrev = $cur
}
Say "--- [file-stats] INTERVAL DIFFS (generated at the sensor boundary) ---"
foreach ($r in $fsRows) { Say $r }

# ---- cumulative, for the closure check on the CURRENT process -----------
# The closure is a property of one process's whole life, so it is read from the
# last line of each, not from a diff.
Say ""
Say "--- closure on the current process (cumulative, last line of each) ---"
# Newest line of each that belongs to the RUNNING process.
$t = $null
foreach ($l in $lines) {
  $o = $null
  try { $o = $l | ConvertFrom-Json } catch { continue }
  if (AfterStart $o) { $t = $o }
}
# * The two lines come from DIFFERENT tickers: the tally every 10 minutes, the
# [file-stats] every 5. Pairing the newest of each makes the file-stats side 5
# minutes AHEAD, and the closure then shows a drift that is pure sampling skew
# (measured: -22, exactly the +22 of the newer 5-minute slice). So take the
# newest [file-stats] line at or BEFORE the tally's timestamp.
$tAt = [datetime]'1970-01-01T00:00:00Z'
if ($null -ne $t) {
  try {
    $tAt = [datetime]::Parse("" + $t.time, [Globalization.CultureInfo]::InvariantCulture,
                             [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
  } catch { }
}
$f = $null
foreach ($l in $fsLines) {
  $o = $null
  try { $o = $l | ConvertFrom-Json } catch { continue }
  if (-not (AfterStart $o)) { continue }
  $d = $null
  try {
    $d = [datetime]::Parse("" + $o.time, [Globalization.CultureInfo]::InvariantCulture,
                           [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()
  } catch { continue }
  if ($d -le $tAt) { $f = $o }
}
if ($null -eq $t) { Say "  no tally line yet for the running process (the first one lands 10 min after start)" }
if ($null -eq $f) { Say "  no [file-stats] line yet for the running process" }
if ($null -ne $t -and $null -ne $f) {
  $sumOps = [int64]$t.op_matched + [int64]$t.op_missed + [int64]$t.op_expired
  $dg = 0; $rg = 0
  if ($f.PSObject.Properties.Name -contains 'delete') { $dg = [int64]$f.delete[0] }
  if ($f.PSObject.Properties.Name -contains 'rename') { $rg = [int64]$f.rename[0] }
  Say ("  tally     utc={0}" -f $t.time)
  Say ("  filestats utc={0}" -f $f.time)
  Say ("  op_matched={0} op_missed={1} op_expired={2} -> sum={3}" -f $t.op_matched, $t.op_missed, $t.op_expired, $sumOps)
  Say ("  [file-stats] delete={0} rename={1} -> sum={2}" -f $dg, $rg, ($dg + $rg))
  Say ("  drift = {0}  (12-3 measured 0 on 5,149; a non-zero drift means the rate below cannot be read)" -f ($sumOps - ($dg + $rg)))
  Say ("  op_recorded={0} op_evicted={1} (fileOpMax is 8192)" -f $t.op_recorded, $t.op_evicted)
  Say ("  actor side: recorded={0} skipped={1} evicted={2}" -f $t.recorded, $t.skipped, $t.evicted)
  if ($sumOps -gt 0) {
    Say ("  cumulative rate = {0:N1}%  (12-3 on the released body: 48.1%)" -f (100.0 * [int64]$t.op_matched / $sumOps))
  }
  # The two lines are logged by different tickers, so they are not sampled at
  # the same instant; a drift of a few events can be that rather than a defect.
  Say ("  NOTE: the [file-stats] line is the newest at or before the tally's time ({0}), because the two tickers differ (10 min vs 5 min)" -f $f.time)
}

# ---- the miss samples that are left -------------------------------------
# If the keyword works, the surveyor move-source misses should stop appearing.
Say ""
Say "--- op miss samples, newest last (what is STILL not attributable) ---"
# Split by the running process, so "the surveyor move source stopped missing"
# is a comparison and not an impression.
$msAll = $tail | Where-Object { $_ -match '"lookup_key"' -and $_ -match '"op"' }
$before = @(); $after = @()
foreach ($l in $msAll) {
  $o = $null
  try { $o = $l | ConvertFrom-Json } catch { continue }
  if ("" + $o.lookup_key -eq '') { continue }
  if (AfterStart $o) { $after += $o } else { $before += $o }
}
function FamOf([string]$k) {
  # Collapse the digits so one churning name is one family.
  $x = $k -replace '\d+', '#'
  $i = $x.LastIndexOf('\')
  if ($i -gt 0) { return $x.Substring(0, $i) + '\' + $x.Substring($i + 1) }
  return $x
}
# * The split is by the RUNNING process's start time, so label it that way.
# Calling the buckets "before/after the swap (hand build)" was true only while
# the hand build was running; on any later body the label asserts something
# false, and a label that lies is worse than no label.
foreach ($pair in @(@('EARLIER processes (before the running one started)', $before), @('THE RUNNING process', $after))) {
  Say ("  == {0}: {1} samples ==" -f $pair[0], @($pair[1]).Count)
  $fam = @{}
  foreach ($o in $pair[1]) {
    $k = FamOf ("" + $o.lookup_key)
    if (-not $fam.ContainsKey($k)) { $fam[$k] = 0 }
    $fam[$k]++
  }
  foreach ($k in ($fam.Keys | Sort-Object { -$fam[$_] } | Select-Object -First 6)) {
    Say ("     {0,5} x {1}" -f $fam[$k], $k)
  }
}
# * The follow-up line is what tells late delivery from never-delivered.
# noteFileOpMiss schedules recordedAfterOp 3 s later and logs recorded_later /
# lag_ms: true means the record landed on the shelf AFTER the miss, i.e. ETW
# delivered it late. Reading only the lookup_key lines (as this script first
# did) loses that distinction.
#
# ---- * false is NOT "it never arrived" ------------------------------------
#
# recordedAfterOp looks ONCE, fileActorLateCheck (3 s) after the miss. A record
# that lands later than that is reported as false with no lag. So false means
# "no qualifying record had arrived by the follow-up check", which lumps
# together arrivals at 3.1 s and arrivals never. The sample is RIGHT-CENSORED,
# exactly as etw-cost-lag-distribution.ps1 and section 19-1 state.
#
# This matters here because this script is used to decide WHERE to look next:
# reading false as "late delivery is ruled out" steers the next experiment away
# from delivery latency, which is the one cause section 17 actually confirmed.
#
# ---- order 24 added a SECOND follow-up line --------------------------------
#
# noteFileOpMiss now logs a far line carrying "recorded_later_far" when the near
# check found nothing (see fileOpLateCheckFar). The tally below must not count
# those as near lines: $o.recorded_later is $null on a far line, and the else
# branch would score it as false.
#
# Measured, not assumed: the previous pattern '"recorded_later"' does NOT match
# a far line, because the closing quote in the pattern cannot match the '_' in
# '"recorded_later_far"'. Fed 3 near + 2 far lines it still returned 3. So this
# was already safe. The ':' below is belt, not a bug fix - it states the intent
# and survives renaming the near field (e.g. to recorded_later_near), which the
# bare pattern would not.
Say ""
Say "  --- recorded_later: did the record arrive AFTER the miss? ---"
$later = $tail | Where-Object { $_ -match '"recorded_later":' -and $_ -match '"op"' }
Say ("  follow-up lines in tail = {0}" -f @($later).Count)
$yes = 0; $no = 0
foreach ($l in $later) {
  $o = $null
  try { $o = $l | ConvertFrom-Json } catch { continue }
  if (-not (AfterStart $o)) { continue }
  if ($o.recorded_later -eq $true) { $yes++ } else { $no++ }
}
Say ("  running process: recorded_later true={0} false={1}" -f $yes, $no)
Say "  true => the record landed after the miss (ETW delivered it late)"
Say "  false => NO QUALIFYING RECORD at the follow-up check (3 s after the miss)."
Say "           * this is censored, NOT proof it never arrived: an arrival at"
Say "             3.1 s and an arrival never are both reported as false."
Say "             Do NOT read it as 'late delivery is ruled out'."
foreach ($l in @($later | Select-Object -Last 6)) {
  $o = $null
  try { $o = $l | ConvertFrom-Json } catch { continue }
  Say ("    utc={0} op={1} recorded_later={2} lag_ms={3} waited_ms={4}" -f $o.time, $o.op, $o.recorded_later, $o.lag_ms, $o.waited_ms)
  Say ("      key = {0}" -f $o.lookup_key)
}

# ---- the far follow-up (order 24): the censored tail, measured --------------
#
# The far line is emitted ONLY when the near check found nothing, so every far
# line is one of the samples the block above had to call "censored". That makes
# the split below the thing sections 19-1 / 23-4 could not state:
#
#   recorded_later_far=true  => it DID arrive, just later than the near check
#   recorded_later_far=false => still nothing after fileOpLateCheckFar
#
# Two things this still cannot do. Both are in fileOpLateCheckFar's comment.
#  1. It cannot tell a genuinely late delivery from the NEXT operation on the
#     same path. Read lag_ms: just above the near deadline => late delivery;
#     close to the far deadline => suspect a second op on a reused path.
#  2. false means "not on the shelf", and a record CAN leave the shelf while the
#     sample is pending. There are two such paths, both only once fileOps is at
#     fileOpMax: the bulk sweep of entries older than fileActorTTL (5 s), and
#     the oldest-entry eviction when that is not enough. A late arrival at
#     miss+4 s is removable by a sweep at miss+10 s. That is why each far line
#     carries BOTH counters as a DELTA over its own pending window
#     (evicted_since_miss / ttl_swept_since_miss): a non-zero value makes that
#     line INCONCLUSIVE, not never-arrived, and only a zero DELTA proves the
#     shelf held the record for that sample. A cumulative counter could not do
#     this - one eviction hours ago would mark every later line unreadable.
Say ""
Say "  --- recorded_later_far: the tail the 3 s check could not see (order 24) ---"
$far = $tail | Where-Object { $_ -match '"recorded_later_far":' -and $_ -match '"op"' }
Say ("  far lines in tail = {0}" -f @($far).Count)
if (@($far).Count -eq 0) {
  Say "  none yet. Either the endpoint predates order 24, or the near check"
  Say "  caught every sampled miss (the far line is skipped when it does)."
} else {
  $fYes = 0; $fNo = 0; $fUnknown = 0
  $fLags = New-Object 'System.Collections.Generic.List[int]'
  foreach ($l in $far) {
    $o = $null
    try { $o = $l | ConvertFrom-Json } catch { continue }
    if (-not (AfterStart $o)) { continue }
    if ($o.recorded_later_far -eq $true) {
      # An arrival is an arrival: losing OTHER records cannot fake one.
      $fYes++; $fLags.Add([int]$o.lag_ms)
    } elseif (([int]$o.evicted_since_miss + [int]$o.ttl_swept_since_miss) -gt 0) {
      # Something left the shelf while this sample was pending, so "not on the
      # shelf at 30 s" does not mean "never delivered".
      $fUnknown++
    } else {
      $fNo++
    }
  }
  Say ("  running process: arrived late={0} still absent={1} INCONCLUSIVE={2}" -f $fYes, $fNo, $fUnknown)

  # ---- order 22: did a record EVER land for that key? --------------------
  # "still absent" has two causes that look identical on the shelf:
  #   A no record was ever filed (the writer event does not exist)
  #   B a record was filed and the next op on the same path took it first
  # puts_since_miss separates them. Without this block the far line is read
  # as A, which is how 25-8 nearly concluded "never arrives".
  # !! puts_watched=false is NOT zero -- it means the sample could not be
  #    watched (same key twice, or the watch cap). Count it apart.
  $pA = 0; $pB = 0; $pUnknown = 0; $pMissing = 0
  foreach ($l in $far) {
    $o = $null
    try { $o = $l | ConvertFrom-Json } catch { continue }
    if (-not (AfterStart $o)) { continue }
    if ($o.recorded_later_far -eq $true) { continue }   # it arrived; A/B does not apply
    if ($l -notmatch '"puts_watched":') { $pMissing++; continue }
    if ($o.puts_watched -ne $true) { $pUnknown++; continue }
    if ([int]$o.puts_since_miss -gt 0) { $pB++ } else { $pA++ }
  }
  if (($pA + $pB + $pUnknown + $pMissing) -gt 0) {
    Say ("  order 22: no record ever filed (A)={0}  filed then taken (B)={1}  not watched={2}  field absent={3}" -f $pA, $pB, $pUnknown, $pMissing)
    if ($pMissing -gt 0) {
      Say ("  * {0} line(s) carry no puts_watched field: that body predates 1.4.47." -f $pMissing)
      Say "    Those lines cannot separate A from B at all - not 'A'."
    }
    if ($pUnknown -gt 0) {
      Say ("  * {0} line(s) have puts_watched=false: the key could not be watched" -f $pUnknown)
      Say "    (same key missed twice, or the watch cap). NOT zero puts."
    }
    if (($pA + $pB) -gt 0) {
      Say ("  => of the separable ones, {0:N1}% had a record filed after the miss (B)" -f (100.0 * $pB / ($pA + $pB)))
      Say "  * B is this instrument's own blind spot: the record did arrive."
    }
  }
  if ($fYes + $fNo -gt 0) {
    Say ("  => of the readable ones, {0:N1}% had in fact arrived after the 3 s check" -f (100.0 * $fYes / ($fYes + $fNo)))
  }
  if ($fUnknown -gt 0) {
    Say ("  * {0} line(s) are INCONCLUSIVE: the shelf dropped entries while they" -f $fUnknown)
    Say "    were pending (evicted_since_miss / ttl_swept_since_miss > 0), so a"
    Say "    late arrival could have been removed before the far look. They are"
    Say "    excluded from the percentage above - do NOT fold them into absent."
  } else {
    Say "  no line lost shelf entries while pending, so 'still absent' is readable."
  }
  if ($fLags.Count -gt 0) {
    $sorted = $fLags.ToArray(); [Array]::Sort($sorted)
    Say ("  late arrivals lag_ms: min={0} median={1} max={2}" -f $sorted[0], $sorted[[int]($sorted.Count / 2)], $sorted[$sorted.Count - 1])
    Say "  * a max near the far deadline is the 'next op on a reused path' trap."
  }
  foreach ($l in @($far | Select-Object -Last 6)) {
    $o = $null
    try { $o = $l | ConvertFrom-Json } catch { continue }
    $pw = '(absent)'; $pc = '-'
    if ($l -match '"puts_watched":') { $pw = "" + $o.puts_watched; $pc = "" + $o.puts_since_miss }
    Say ("    utc={0} op={1} far={2} lag_ms={3} waited_ms={4} near={5} evicted={6} swept={7} puts_watched={8} puts={9}" -f $o.time, $o.op, $o.recorded_later_far, $o.lag_ms, $o.waited_ms, $o.near_waited_ms, $o.evicted_since_miss, $o.ttl_swept_since_miss, $pw, $pc)
    Say ("      key = {0}" -f $o.lookup_key)
  }
}

Say ""
Say "  --- newest few, verbatim ---"
$ms = $msAll | Select-Object -Last 4
foreach ($l in $ms) {
  $o = $null
  try { $o = $l | ConvertFrom-Json } catch { continue }
  Say ("  utc={0} op={1} gate={2} held={3}" -f $o.time, $o.op, $o.gate, $o.held)
  Say ("    lookup_key = {0}" -f $o.lookup_key)
}

# ---- order 22: the residual broken down by key ----------------------------
# !! The residual comes from TWO paths and the agent counts them in TWO tables:
#      op_missed  -> waited out the window and found nothing  (top / other)
#      op_expired -> a record was there but past its TTL      (top_expired / ...)
# Measured 2026-11-19 on ENDPOINT-01: expired was 64% of the residual, so reading
# only the first table answers about a third of the question. ADD THEM.
# !! Each table holds the FIRST 64 distinct keys, not the top 64: a key first
#    seen after the table filled lands in `other`. A key missing from the table
#    is not evidence that it is rare.
Say ""
Say "  --- residual by key (order 22) ---"
# !! Take the newest line OF THE RUNNING PROCESS. The tables are cumulative
#    per process and the ticker is 10 minutes, so right after an update the
#    retained log still holds the PREVIOUS process's breakdown while the new
#    one has emitted none. Picking the last line regardless would report the
#    old body's counts next to this body's totals -- two different origins in
#    one report -- and could call a fixed body "pre-fix" from an older line.
#    Every other section here filters with AfterStart; this one must too.
$brkAll = $tail | Where-Object { $_ -match '"distinct":' -and $_ -match '"other":' }
$brk = $null
foreach ($l in $brkAll) {
  $c = $null
  try { $c = $l | ConvertFrom-Json } catch { continue }
  if (AfterStart $c) { $brk = $l }
}
if (-not $brk) {
  if (@($brkAll).Count -gt 0) {
    Say ("  none from the RUNNING process yet ({0} line(s) belong to earlier ones)." -f @($brkAll).Count)
    Say "  * the tables are per-process and the ticker is 10 min, so this is"
    Say "    expected right after an update. Do NOT read the earlier lines as"
    Say "    this body's residual."
  } else {
    Say "  none yet. Either the endpoint predates 1.4.47, or no op has missed."
    Say "  * absent is not zero: check the agent's version before reading it so."
  }
} else {
  $o = $null
  try { $o = $brk | ConvertFrom-Json } catch { $o = $null }
  if ($null -eq $o) { Say "  (could not parse the breakdown line)" } else {
    Say ("  as of {0}" -f $o.time)
    # !! other=0 does NOT mean every key is printed. The emitter used to pass 8
    #    while the table holds 64, and `other` counts only what the TABLE
    #    dropped -- so 28 distinct keys showed 8 rows with other=0, and the
    #    reading "all 28 are SSM paths" was unsupported (25-13-5). Say the
    #    coverage out loud instead of leaving it to be inferred.
    Say ("  op_missed  table: distinct={0} other={1}" -f $o.distinct, $o.other)
    foreach ($row in @($o.top)) { Say ("    " + $row) }
    if (@($o.top).Count -lt $o.distinct) {
      Say ("  * only {0} of {1} keys are printed -- this body truncates the line." -f @($o.top).Count, $o.distinct)
      Say "    Do NOT read the printed keys as the whole population."
    }
    if ($brk -match '"top_expired":') {
      Say ("  op_expired table: distinct={0} other={1}" -f $o.distinct_expired, $o.other_expired)
      foreach ($row in @($o.top_expired)) { Say ("    " + $row) }
      if (@($o.top_expired).Count -lt $o.distinct_expired) {
        Say ("  * only {0} of {1} expired keys are printed -- this body truncates the line." -f @($o.top_expired).Count, $o.distinct_expired)
        Say "    Do NOT read the printed keys as the whole population."
      }
      # The lag buckets say WHY these expired, which the keys alone cannot.
      # op_expired means the lookup DID arrive, just later than fileActorTTL
      # (5 s) -- a record nothing ever looks up is swept instead, and never
      # reaches this counter.
      if ($brk -match '"expired_lag_5_10s":') {
        Say ("  expired lag: 5-10s={0} 10-30s={1} >30s={2} max={3} ms" -f `
             $o.expired_lag_5_10s, $o.expired_lag_10_30s, $o.expired_lag_30s_plus, $o.expired_lag_max_ms)
        $lagSum = [int]$o.expired_lag_5_10s + [int]$o.expired_lag_10_30s + [int]$o.expired_lag_30s_plus
        Say ("  * buckets sum to {0}; it should equal op_expired in the tally above." -f $lagSum)
      } else {
        # Do not name a version here: the body that first carries this has not
        # been cut yet, and a guessed number reads as a measurement.
        Say "  expired lag: ABSENT in this body (predates the lag buckets)."
        Say "  * without it, 'why was the lookup later than 5 s' cannot be read at all."
      }
    } else {
      Say "  op_expired table: ABSENT in this body (pre-fix)."
      Say "  * the expired path was the LARGER half when measured (64%), so the"
      Say "    table above is not 'the residual broken down' on its own."
    }
  }
}

Emit
exit 0
